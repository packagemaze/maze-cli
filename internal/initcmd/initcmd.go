// Package initcmd implements `maze init`: browser-assisted Organization setup
// and local OS keyring sign-in via a localhost loopback hand-back and Token Flow.
// Token Secrets are stored exclusively in the OS keyring via internal/login and
// are never written in plaintext to disk or printed to stdout/stderr.
package initcmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/packagemaze/maze-cli/internal/ci"
	"github.com/packagemaze/maze-cli/internal/endpoint"
	"github.com/packagemaze/maze-cli/internal/login"
	"github.com/packagemaze/maze-cli/internal/servertext"
	"github.com/packagemaze/maze-cli/internal/tokensource"
)

const (
	DefaultTimeout = 100 * time.Second

	ExitSuccess = 0
	ExitBlocked = 2
	ExitTimeout = 75
)

type Config struct {
	APIURL                 string
	WebURL                 string
	PackageClientURL       string
	Organization           string
	Feeds                  []string
	Purpose                string
	Profile                string
	TokenName              string
	NoBrowser              bool
	Device                 bool
	Agent                  bool
	JSON                   bool
	Timeout                time.Duration
	AllowInsecureLocalhost bool
}

type Dependencies struct {
	Env           ci.LookupEnv
	WorkDir       func() (string, error)
	DetectRemote  func(startDir string) GitRemote
	Listen        func() (net.Listener, error)
	GenerateNonce func() (string, error)
	Login         login.Dependencies
	RunLogin      func(ctx context.Context, cfg login.Config, deps login.Dependencies) (login.Result, error)
	OpenBrowser   func(url string) error
	Stderr        io.Writer
}

// Outcome describes a structured terminal result of `maze init` without carrying any Token Secret.
type Outcome struct {
	Status            string              `json:"status"`
	ExitCode          int                 `json:"-"`
	Organization      *login.Organization `json:"organization,omitempty"`
	UserLogin         string              `json:"user_login,omitempty"`
	Profile           string              `json:"profile,omitempty"`
	KeyringName       string              `json:"keyring,omitempty"`
	NativePyPIKeyring bool                `json:"native_pypi_keyring,omitempty"`
	Feeds             []login.ProfileFeed `json:"feeds,omitempty"`
	StoppedOutcome    string              `json:"outcome,omitempty"`
	Message           string              `json:"message,omitempty"`
}

func DefaultDependencies() Dependencies {
	loginDeps := login.DefaultDependencies()
	return Dependencies{
		Env:           ci.DefaultLookupEnv,
		WorkDir:       os.Getwd,
		DetectRemote:  DetectGitHubRemote,
		Listen:        defaultLoopbackListener,
		GenerateNonce: defaultNonce,
		Login:         loginDeps,
		RunLogin:      login.Run,
		OpenBrowser:   login.OpenBrowser,
	}
}

// Run executes `maze init`, handling CI refusal, optional /onboard loopback hand-back,
// and Token Flow keyring sign-in with structured exit codes (0, 2, 75).
func Run(ctx context.Context, cfg Config, deps Dependencies) (Outcome, error) {
	deps = normalizeDeps(deps)

	if tokensource.InCI(deps.Env) {
		return Outcome{
			Status:   "ci_not_supported",
			ExitCode: ExitBlocked,
			Message:  "maze init is for interactive sign-in on a person's machine; in CI, use maze auth exchange-oidc instead.",
		}, nil
	}

	timeout := cfg.Timeout
	if timeout == 0 {
		timeout = DefaultTimeout
	}
	if timeout < 0 {
		return Outcome{}, errors.New("--timeout must be positive")
	}

	orgSlug := strings.TrimSpace(cfg.Organization)
	if orgSlug != "" && !endpoint.ValidFeedSegment(orgSlug) {
		return Outcome{}, errors.New("--org must be an Organization slug")
	}

	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	noBrowser := cfg.NoBrowser || cfg.Device
	var redirectCh chan string

	if orgSlug == "" {
		srv, err := StartLoopback(deps.Listen, deps.GenerateNonce)
		if err != nil {
			return Outcome{}, err
		}
		defer srv.Close()

		remote := detectRemoteBestEffort(deps)
		onboardURL, err := OnboardURL(cfg.WebURL, srv.Port(), srv.Nonce(), remote)
		if err != nil {
			return Outcome{}, err
		}
		announceOnboard(deps, onboardURL, noBrowser, cfg.Agent)

		select {
		case event := <-srv.Events():
			if event.Kind == CallbackStopped {
				return Outcome{
					Status:         "stopped",
					ExitCode:       ExitBlocked,
					StoppedOutcome: event.Outcome,
					Message:        stoppedMessage(event.Outcome, event.Message),
				}, nil
			}
			orgSlug = event.Organization
			redirectCh = event.RedirectCh
		case <-runCtx.Done():
			if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
				return Outcome{
					Status:   "timeout",
					ExitCode: ExitTimeout,
					Message:  timeoutMessage(cfg.Agent),
				}, nil
			}
			return Outcome{}, runCtx.Err()
		}
	}

	loginCfg := login.Config{
		APIURL:                 cfg.APIURL,
		PackageClientURL:       cfg.PackageClientURL,
		Organization:           orgSlug,
		Feeds:                  cfg.Feeds,
		Purpose:                cfg.Purpose,
		Profile:                cfg.Profile,
		TokenName:              cfg.TokenName,
		NoBrowser:              noBrowser,
		AllowInsecureLocalhost: cfg.AllowInsecureLocalhost,
	}
	loginDeps := deps.Login
	loginDeps.Stderr = deps.Stderr

	if redirectCh != nil {
		var closeOnce sync.Once
		defer closeOnce.Do(func() { close(redirectCh) })
		var sendOnce sync.Once
		loginCfg.NoBrowser = false
		loginDeps.OpenBrowser = func(approvalURL string) error {
			delivered := false
			sendOnce.Do(func() {
				select {
				case redirectCh <- approvalURL:
					delivered = true
				default:
				}
			})
			if delivered {
				return nil
			}
			if !noBrowser && deps.OpenBrowser != nil {
				return deps.OpenBrowser(approvalURL)
			}
			return errors.New("browser opening disabled")
		}
	} else {
		loginDeps.OpenBrowser = deps.OpenBrowser
	}

	result, err := deps.RunLogin(runCtx, loginCfg, loginDeps)
	if err != nil {
		return classifyLoginError(err, cfg.Agent)
	}

	org := result.Organization
	return Outcome{
		Status:            "signed_in",
		ExitCode:          ExitSuccess,
		Organization:      &org,
		UserLogin:         result.UserLogin,
		Profile:           result.Profile,
		KeyringName:       result.KeyringName,
		NativePyPIKeyring: result.NativePyPIKeyring,
		Feeds:             result.Feeds,
	}, nil
}

func normalizeDeps(deps Dependencies) Dependencies {
	defaults := DefaultDependencies()
	if deps.Env == nil {
		deps.Env = defaults.Env
	}
	if deps.WorkDir == nil {
		deps.WorkDir = defaults.WorkDir
	}
	if deps.DetectRemote == nil {
		deps.DetectRemote = defaults.DetectRemote
	}
	if deps.Listen == nil {
		deps.Listen = defaults.Listen
	}
	if deps.GenerateNonce == nil {
		deps.GenerateNonce = defaults.GenerateNonce
	}
	if deps.RunLogin == nil {
		deps.RunLogin = defaults.RunLogin
	}
	if deps.OpenBrowser == nil {
		deps.OpenBrowser = defaults.OpenBrowser
	}
	if deps.Stderr == nil {
		deps.Stderr = io.Discard
	}
	return deps
}

func detectRemoteBestEffort(deps Dependencies) GitRemote {
	dir, err := deps.WorkDir()
	if err != nil || strings.TrimSpace(dir) == "" {
		return GitRemote{}
	}
	return deps.DetectRemote(dir)
}

func announceOnboard(deps Dependencies, onboardURL string, noBrowser bool, agent bool) {
	opened := false
	if !noBrowser && deps.OpenBrowser != nil {
		opened = deps.OpenBrowser(onboardURL) == nil
	}
	safeURL := servertext.Line(onboardURL)
	if agent {
		if opened {
			_, _ = fmt.Fprintf(deps.Stderr, "Opened your browser to sign in to PackageMaze (%s). Wait for the user to finish in the browser; do not re-run maze init while waiting.\n", safeURL)
		} else {
			_, _ = fmt.Fprintf(deps.Stderr, "Ask the user to open this URL to sign in to PackageMaze: %s\nWaiting for browser sign-in...\n", safeURL)
		}
		return
	}
	if opened {
		_, _ = fmt.Fprintln(deps.Stderr, "Opened your browser to sign in to PackageMaze. Waiting...")
		_, _ = fmt.Fprintf(deps.Stderr, "If it didn't open, visit:\n%s\n", safeURL)
		return
	}
	_, _ = fmt.Fprintln(deps.Stderr, "Open this URL in your browser to sign in to PackageMaze:")
	_, _ = fmt.Fprintln(deps.Stderr, safeURL)
	_, _ = fmt.Fprintln(deps.Stderr, "Waiting...")
}

func classifyLoginError(err error, agent bool) (Outcome, error) {
	var refused *login.RefusedError
	if errors.As(err, &refused) {
		switch refused.Code {
		case "token_flow_denied":
			return Outcome{
				Status:   "denied",
				ExitCode: ExitBlocked,
				Message:  "Token approval was denied in the browser.",
			}, nil
		case "token_flow_expired":
			return Outcome{
				Status:   "timeout",
				ExitCode: ExitTimeout,
				Message:  timeoutMessage(agent),
			}, nil
		}
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, login.ErrExpired) {
		return Outcome{
			Status:   "timeout",
			ExitCode: ExitTimeout,
			Message:  timeoutMessage(agent),
		}, nil
	}
	return Outcome{}, err
}

func stoppedMessage(outcome string, customMessage string) string {
	if cleaned := servertext.Line(customMessage); cleaned != "" {
		return cleaned
	}
	if outcome == "owner_needed" {
		return "A GitHub organization owner needs to install the PackageMaze GitHub App first."
	}
	return "This GitHub organization is already set up on PackageMaze. Ask an Organization Admin to invite you or share a join link."
}

func timeoutMessage(agent bool) string {
	if agent {
		return "Timed out waiting for browser sign-in or Token approval. Ask the user to finish in their open browser tab before running maze init again."
	}
	return "Timed out waiting for browser sign-in or Token approval. Finish in your open browser tab, or run maze init again if you closed it."
}
