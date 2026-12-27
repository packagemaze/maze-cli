package login

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/packagemaze/maze-cli/internal/endpoint"
	"github.com/packagemaze/maze-cli/internal/keystore"
	"github.com/packagemaze/maze-cli/internal/servertext"
)

const defaultLogoutAPIURL = "https://api.packagemaze.com/v1"

// RevokeState describes whether PackageMaze confirmed server-side revocation
// for a logged-out profile's Token.
type RevokeState string

const (
	// RevokeStateRevoked means PackageMaze confirmed the Token was revoked.
	RevokeStateRevoked RevokeState = "revoked"
	// RevokeStateRejected means PackageMaze returned HTTP 401 for the Token
	// (already revoked, expired, invalid, or ineligible for self-revocation).
	RevokeStateRejected RevokeState = "rejected"
	// RevokeStateUnsupported means the server answered HTTP 404 or 405 and
	// does not support self-revocation yet.
	RevokeStateUnsupported RevokeState = "unsupported"
	// RevokeStateNoSecret means no Token Secret was found in the OS keyring so
	// PackageMaze could not be contacted to revoke it.
	RevokeStateNoSecret RevokeState = "no_secret"
	// RevokeStateUnsafeURL means the profile's saved API URL failed validation
	// so maze refused to send the Token Secret over it.
	RevokeStateUnsafeURL RevokeState = "unsafe_url"
	// RevokeStateFailed means server revocation could not be completed due to a
	// network, HTTP, or keyring read error.
	RevokeStateFailed RevokeState = "failed"
)

// LogoutOptions configures server-side revocation and local cleanup for a saved
// profile.
type LogoutOptions struct {
	AllowInsecureLocalhost bool
	DefaultAPIURL          string
	HTTPClient             *http.Client
	SecretStore            keystore.Store
	Now                    func() time.Time
}

// LogoutResult reports the outcome of logging out one saved profile without
// ever carrying a Token Secret.
type LogoutResult struct {
	Profile        string
	Organization   string
	TokenID        string
	RevokeState    RevokeState
	RevokeDetail   string
	LocallyExpired bool
	ExpiresAt      string
}

// LogoutProfile attempts to revoke the saved profile's Token on PackageMaze
// before removing the profile from credentials.json and deleting its Token (and
// any unshared PyPI keyring entries) from the OS keyring.
//
// Server revocation failures degrade gracefully: local credentials are still
// removed, and the returned LogoutResult records why server revocation did or
// did not happen. An error is returned only when input validation or local
// credential removal itself fails.
func LogoutProfile(ctx context.Context, path string, name string, opts LogoutOptions) (LogoutResult, error) {
	if !ValidProfileName(name) {
		return LogoutResult{}, errors.New("profile name must be 1-64 letters, numbers, dots, underscores or hyphens")
	}
	profiles, err := LoadProfiles(path)
	if err != nil {
		return LogoutResult{}, err
	}
	saved, ok := profiles[name]
	if !ok {
		return LogoutResult{}, fmt.Errorf("profile %s is not in %s", servertext.Line(name), path)
	}

	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	locallyExpired := false
	if expiresAt, parseErr := time.Parse(time.RFC3339, strings.TrimSpace(saved.ExpiresAt)); parseErr == nil && !nowFn().Before(expiresAt) {
		locallyExpired = true
	}

	result := LogoutResult{
		Profile:        name,
		Organization:   saved.Organization,
		TokenID:        saved.TokenID,
		LocallyExpired: locallyExpired,
		ExpiresAt:      strings.TrimSpace(saved.ExpiresAt),
	}

	result.RevokeState, result.RevokeDetail, result.TokenID = revokeProfileToken(ctx, name, saved, opts)

	if _, err := DeleteProfileWithSecret(path, name, opts.SecretStore); err != nil {
		return result, err
	}
	return result, nil
}

func revokeProfileToken(ctx context.Context, name string, saved Profile, opts LogoutOptions) (RevokeState, string, string) {
	tokenID := saved.TokenID
	if opts.SecretStore == nil {
		return RevokeStateNoSecret, "no OS keyring is configured", tokenID
	}
	secret, err := opts.SecretStore.Get(keystore.ProfileService, name)
	if errors.Is(err, keystore.ErrNotFound) {
		return RevokeStateNoSecret, "no Token was found in the OS keyring", tokenID
	}
	if err != nil {
		return RevokeStateFailed, servertext.Line(err.Error()), tokenID
	}
	token := strings.TrimSpace(secret)
	if token == "" {
		return RevokeStateNoSecret, "no Token was found in the OS keyring", tokenID
	}

	apiURL := strings.TrimSpace(saved.APIURL)
	if apiURL == "" {
		apiURL = strings.TrimSpace(opts.DefaultAPIURL)
	}
	if apiURL == "" {
		apiURL = defaultLogoutAPIURL
	}
	if err := validateRevokeAPIURL(apiURL, opts.AllowInsecureLocalhost); err != nil {
		return RevokeStateUnsafeURL, servertext.Line(err.Error()), tokenID
	}

	client := Client{
		APIURL:     apiURL,
		HTTPClient: opts.HTTPClient,
	}
	revoked, err := client.Revoke(ctx, token)
	if err == nil {
		if strings.TrimSpace(revoked.TokenID) != "" {
			tokenID = strings.TrimSpace(revoked.TokenID)
		}
		return RevokeStateRevoked, "", tokenID
	}

	state, detail := classifyRevokeError(err, token)
	return state, detail, tokenID
}

func validateRevokeAPIURL(rawURL string, allowInsecureLocalhost bool) error {
	trimmed := strings.TrimSpace(rawURL)
	if err := endpoint.ValidateURL("api-url", trimmed, allowInsecureLocalhost); err != nil {
		return err
	}
	for _, r := range trimmed {
		if r < 0x20 || r >= 0x7f {
			return errors.New("saved api_url contains unsafe or non-ASCII characters")
		}
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return err
	}
	if parsed.User != nil {
		return errors.New("saved api_url must not contain credentials")
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return errors.New("saved api_url must not contain query parameters or a fragment")
	}
	return nil
}

func classifyRevokeError(err error, token string) (RevokeState, string) {
	var refused *RefusedError
	if errors.As(err, &refused) {
		switch {
		case refused.StatusCode >= 300 && refused.StatusCode < 400:
			return RevokeStateFailed, fmt.Sprintf("PackageMaze returned an unexpected HTTP %d redirect", refused.StatusCode)
		case refused.StatusCode == http.StatusUnauthorized:
			if strings.EqualFold(strings.TrimSpace(refused.Code), "token_required") {
				return RevokeStateFailed, servertext.Line(refused.Error(), token)
			}
			return RevokeStateRejected, servertext.Line(refused.Error(), token)
		case refused.StatusCode == http.StatusNotFound || refused.StatusCode == http.StatusMethodNotAllowed:
			return RevokeStateUnsupported, fmt.Sprintf("HTTP %d", refused.StatusCode)
		default:
			return RevokeStateFailed, servertext.Line(refused.Error(), token)
		}
	}
	return RevokeStateFailed, servertext.Line(err.Error(), token)
}
