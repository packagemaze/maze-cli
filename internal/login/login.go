// Package login gets a person's machine a PackageMaze Token through one
// browser approval: start a Token request, let the person approve it where
// they are signed in, collect the Token once, save it to a profile and verify
// it. The Token Secret is never printed or logged.
package login

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/packagemaze/maze-cli/internal/endpoint"
	"github.com/packagemaze/maze-cli/internal/keystore"
	"github.com/packagemaze/maze-cli/internal/servertext"
)

const (
	defaultInterval          = 2 * time.Second
	maxPollInterval          = 2 * time.Minute
	maxFlowLifetime          = 30 * time.Minute
	maxTokenName             = 80
	keyringAvailabilityProbe = "__packagemaze_availability_check__"
)

type Config struct {
	APIURL                 string
	PackageClientURL       string
	Organization           string
	Feeds                  []string
	Purpose                string
	Profile                string
	TokenName              string
	NoBrowser              bool
	AllowInsecureLocalhost bool
}

type Dependencies struct {
	HTTPClient  *http.Client
	OpenBrowser func(url string) error
	Sleep       func(ctx context.Context, d time.Duration) error
	Now         func() time.Time
	ConfigDir   func() (string, error)
	Hostname    func() (string, error)
	SecretStore keystore.Store
	Stderr      io.Writer
}

type Result struct {
	Organization      Organization
	Profile           string
	Path              string
	UserLogin         string
	Feeds             []ProfileFeed
	KeyringName       string
	NativePyPIKeyring bool
}

// Run starts the request, waits for the person's decision and saves the Token
// in the OS keyring. It never writes the Token Secret to disk in plaintext.
func Run(ctx context.Context, config Config, deps Dependencies) (Result, error) {
	request, profile, err := resolve(config, deps)
	if err != nil {
		return Result{}, err
	}
	if err := checkSecretStoreAvailable(profile, deps.SecretStore); err != nil {
		return Result{}, err
	}
	client := Client{APIURL: config.APIURL, HTTPClient: deps.HTTPClient}
	started, err := client.Start(ctx, request)
	if err != nil {
		return Result{}, err
	}
	if err := validateApprovalURL(started.ApprovalURL, config.APIURL, config.AllowInsecureLocalhost); err != nil {
		return Result{}, fmt.Errorf("PackageMaze sent an approval link maze will not open: %w", err)
	}
	announce(deps, config, started)
	collected, err := waitForApproval(ctx, client, started, deps)
	if err != nil {
		return Result{}, err
	}
	if !endpoint.ValidFeedSegment(collected.Organization.Slug) || !strings.EqualFold(collected.Organization.Slug, request.Organization) {
		return Result{}, fmt.Errorf("PackageMaze returned a Token for Organization %s, not the requested Organization %s", servertext.Line(collected.Organization.Slug), request.Organization)
	}
	configDir, err := deps.ConfigDir()
	if err != nil {
		return Result{}, fmt.Errorf("find the user config directory: %w", err)
	}
	path := CredentialsPath(configDir)
	feeds := profileFeedsFromCollected(collected, config.PackageClientURL)
	saved := Profile{
		APIURL:           config.APIURL,
		PackageClientURL: config.PackageClientURL,
		Organization:     collected.Organization.Slug,
		UserLogin:        strings.TrimSpace(collected.UserLogin),
		Feeds:            feeds,
		TokenID:          collected.TokenID,
		ExpiresAt:        collected.ExpiresAt,
	}
	if err := SaveProfileWithSecret(path, profile, saved, collected.TokenSecret, deps.SecretStore); err != nil {
		return Result{}, fmt.Errorf("save profile %s: %w", profile, err)
	}
	if len(collected.Feeds) > 0 {
		if err := client.Verify(ctx, collected.TokenSecret, collected.Feeds[0].ID); err != nil {
			return Result{}, fmt.Errorf("the Token was saved to profile %s but did not verify: %w", profile, err)
		}
	}
	return Result{
		Organization:      collected.Organization,
		Profile:           profile,
		Path:              path,
		UserLogin:         saved.UserLogin,
		Feeds:             feeds,
		KeyringName:       deps.SecretStore.Name(),
		NativePyPIKeyring: keystore.SupportsNativePyPI(deps.SecretStore),
	}, nil
}

func checkSecretStoreAvailable(profile string, store keystore.Store) error {
	if store == nil {
		return fmt.Errorf("save profile %s: %w (maze auth login stores Tokens only in an OS keyring and never in plaintext; in headless or CI environments, set MAZE_TOKEN or use maze auth exchange-oidc)", profile, keystore.ErrUnavailable)
	}
	if _, err := store.Get(keystore.ProfileService, keyringAvailabilityProbe); errors.Is(err, keystore.ErrUnavailable) {
		return fmt.Errorf("save profile %s: %w (maze auth login stores Tokens only in an OS keyring and never in plaintext; in headless or CI environments, set MAZE_TOKEN or use maze auth exchange-oidc)", profile, err)
	}
	return nil
}

func profileFeedsFromCollected(collected *Collected, packageClientURL string) []ProfileFeed {
	if len(collected.Feeds) == 0 {
		return nil
	}
	baseDomain := strings.TrimRight(strings.TrimSpace(packageClientURL), "/")
	feeds := make([]ProfileFeed, 0, len(collected.Feeds))
	for _, feed := range collected.Feeds {
		baseURL := strings.TrimRight(strings.TrimSpace(feed.FeedBaseURL), "/")
		if baseURL == "" && baseDomain != "" && endpoint.ValidFeedSegment(feed.Name) {
			baseURL = baseDomain + "/" + collected.Organization.Slug + "/" + feed.Name
		}
		feeds = append(feeds, ProfileFeed{
			ID:               feed.ID,
			Name:             feed.Name,
			ArtifactProtocol: strings.TrimSpace(feed.ArtifactProtocol),
			FeedBaseURL:      baseURL,
		})
	}
	return feeds
}

func validateApprovalURL(approvalURL string, apiURL string, allowInsecureLocalhost bool) error {
	trimmed := strings.TrimSpace(approvalURL)
	if err := endpoint.ValidateURL("approval-url", trimmed, allowInsecureLocalhost); err != nil {
		return err
	}
	for _, r := range trimmed {
		if r < 0x20 || r >= 0x7f {
			return errors.New("approval-url contains unsafe or non-ASCII characters")
		}
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return err
	}
	if parsed.User != nil {
		return errors.New("approval-url must not contain credentials")
	}
	if !trustedApprovalHost(parsed.Hostname(), apiURL) {
		return fmt.Errorf("approval-url host %s does not match the configured PackageMaze site", servertext.Line(parsed.Hostname()))
	}
	return nil
}

func trustedApprovalHost(host string, apiURL string) bool {
	lower := strings.ToLower(strings.TrimSpace(host))
	if lower == "" {
		return false
	}
	if lower == "packagemaze.com" || strings.HasSuffix(lower, ".packagemaze.com") {
		return true
	}
	apiParsed, err := url.Parse(strings.TrimSpace(apiURL))
	if err != nil {
		return false
	}
	apiHost := strings.ToLower(strings.TrimSpace(apiParsed.Hostname()))
	if apiHost == "" {
		return false
	}
	if lower == apiHost {
		return true
	}
	if isLoopbackHost(apiHost) && isLoopbackHost(lower) {
		return true
	}
	apiParent := parentDomain(apiHost)
	return apiParent != "" && (lower == apiParent || strings.HasSuffix(lower, "."+apiParent))
}

func isLoopbackHost(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

func parentDomain(host string) string {
	parts := strings.Split(host, ".")
	if len(parts) < 3 {
		return ""
	}
	return strings.Join(parts[1:], ".")
}

func resolve(config Config, deps Dependencies) (StartRequest, string, error) {
	organization := strings.TrimSpace(config.Organization)
	if !endpoint.ValidFeedSegment(organization) {
		return StartRequest{}, "", errors.New("--org must be an Organization slug")
	}
	access, err := accessFor(config.Purpose)
	if err != nil {
		return StartRequest{}, "", err
	}
	feeds, err := feedNames(organization, config.Feeds)
	if err != nil {
		return StartRequest{}, "", err
	}
	profile := strings.TrimSpace(config.Profile)
	if profile == "" {
		profile = organization
	}
	if !ValidProfileName(profile) {
		return StartRequest{}, "", errors.New("--profile must be 1-64 letters, numbers, dots, underscores or hyphens")
	}
	return StartRequest{Organization: organization, Access: access, Feeds: feeds, TokenName: tokenName(config.TokenName, deps)}, profile, nil
}

func accessFor(purpose string) (string, error) {
	switch strings.TrimSpace(purpose) {
	case "", "install":
		return "read", nil
	case "publish":
		return "read_publish", nil
	default:
		return "", errors.New("--purpose must be install or publish")
	}
}

// feedNames accepts `feed` or `org/feed`; none means every Feed of the Organization.
func feedNames(organization string, values []string) (any, error) {
	if len(values) == 0 {
		return "all", nil
	}
	names := make([]string, 0, len(values))
	for _, value := range values {
		name := strings.TrimSpace(value)
		if org, feed, ok := endpoint.SplitFeedSlug(name); ok {
			if org != organization {
				return nil, fmt.Errorf("--feed %s is not in Organization %s", value, organization)
			}
			name = feed
		}
		if !endpoint.ValidFeedSegment(name) {
			return nil, fmt.Errorf("--feed %s is not a Feed name", value)
		}
		names = append(names, name)
	}
	return names, nil
}

func tokenName(requested string, deps Dependencies) string {
	name := strings.TrimSpace(requested)
	if name == "" {
		name = "maze CLI"
		if deps.Hostname != nil {
			if host, err := deps.Hostname(); err == nil && strings.TrimSpace(host) != "" {
				name = "maze CLI on " + strings.TrimSpace(host)
			}
		}
	}
	if len(name) > maxTokenName {
		name = strings.TrimSpace(name[:maxTokenName])
	}
	return name
}

func announce(deps Dependencies, config Config, started Started) {
	approvalURL := strings.TrimSpace(started.ApprovalURL)
	opened := false
	if !config.NoBrowser && deps.OpenBrowser != nil {
		opened = deps.OpenBrowser(approvalURL) == nil
	}
	if opened {
		fmt.Fprintln(deps.Stderr, "Your browser should have opened to approve a PackageMaze Token.")
		fmt.Fprintln(deps.Stderr, "If it didn't, open this URL yourself:")
	} else {
		fmt.Fprintln(deps.Stderr, "Open this URL in a browser where you are signed in to PackageMaze, and approve the Token:")
	}
	fmt.Fprintln(deps.Stderr, servertext.Line(approvalURL))
	fmt.Fprintln(deps.Stderr, "Waiting for approval...")
}

// waitForApproval collects until PackageMaze hands over the Token, refuses, or the request
// expires. Collect is safe to repeat: a repeat collect of an already collected request revokes
// that Token and returns a new one.
func waitForApproval(ctx context.Context, client Client, started Started, deps Dependencies) (*Collected, error) {
	interval := defaultInterval
	if started.IntervalSeconds > 0 {
		if started.IntervalSeconds > int(maxPollInterval/time.Second) {
			interval = maxPollInterval
		} else {
			interval = time.Duration(started.IntervalSeconds) * time.Second
		}
	}
	expiresAt, err := time.Parse(time.RFC3339, started.ExpiresAt)
	if err != nil {
		return nil, fmt.Errorf("PackageMaze sent an invalid Token request expiry: %w", err)
	}
	if maxDeadline := deps.Now().Add(maxFlowLifetime); expiresAt.After(maxDeadline) {
		expiresAt = maxDeadline
	}
	for {
		collected, err := client.Collect(ctx, started)
		if collected != nil {
			return collected, nil
		}
		wait := interval
		if err != nil {
			retryAfter, retry := retryableCollect(err)
			if !retry {
				return nil, err
			}
			wait = max(interval, retryAfter)
		}
		remaining := expiresAt.Sub(deps.Now())
		if remaining <= 0 || wait >= remaining {
			return nil, expired(err)
		}
		if wait > maxPollInterval {
			wait = maxPollInterval
		}
		if err != nil {
			fmt.Fprintln(deps.Stderr, "PackageMaze asked maze to try again; retrying...")
		}
		if err := deps.Sleep(ctx, wait); err != nil {
			return nil, err
		}
	}
}

// ErrExpired reports that a Token request expired before approval was collected.
var ErrExpired = errors.New("the Token request expired before maze received a Token; run maze auth login again")

func expired(last error) error {
	if last == nil {
		return ErrExpired
	}
	return fmt.Errorf("%w (last answer: %w)", ErrExpired, last)
}

// retryableCollect is a collect worth repeating: no readable answer, token_flow_retry, throttling
// or an unavailable server. Any other token_flow_* code is final.
func retryableCollect(err error) (time.Duration, bool) {
	if errors.Is(err, errUnanswered) {
		return 0, true
	}
	var refused *RefusedError
	if !errors.As(err, &refused) {
		return 0, false
	}
	if refused.Code == "token_flow_retry" {
		return refused.RetryAfter, true
	}
	if strings.HasPrefix(refused.Code, "token_flow_") {
		return 0, false
	}
	switch refused.StatusCode {
	case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return refused.RetryAfter, true
	default:
		return 0, false
	}
}

// SleepContext waits for d, or returns early when ctx ends.
func SleepContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// DefaultDependencies are the real browser, clock, config directory, host name, and OS keyring.
func DefaultDependencies() Dependencies {
	return Dependencies{
		ConfigDir:   os.UserConfigDir,
		Hostname:    os.Hostname,
		OpenBrowser: OpenBrowser,
		SecretStore: keystore.Default(),
		Sleep:       SleepContext,
		Now:         time.Now,
	}
}
