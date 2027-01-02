package cli

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/packagemaze/maze-cli/internal/auth"
	"github.com/packagemaze/maze-cli/internal/endpoint"
	"github.com/packagemaze/maze-cli/internal/keystore"
	"github.com/packagemaze/maze-cli/internal/login"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func fakeHTTPClient(fn func(*http.Request) (*http.Response, error)) *http.Client {
	return &http.Client{Transport: roundTripFunc(fn)}
}

func fakeHTTPResponse(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func seedProfileCLI(t *testing.T, profiles map[string]struct {
	profile login.Profile
	secret  string
}) (string, *keystore.MemoryStore, auth.Dependencies) {
	t.Helper()
	dir := t.TempDir()
	store := keystore.NewMemoryStore()
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	for name, entry := range profiles {
		if err := login.SaveProfileWithSecret(login.CredentialsPath(dir), name, entry.profile, entry.secret, store); err != nil {
			t.Fatal(err)
		}
	}
	deps := auth.Dependencies{
		ConfigDir:   func() (string, error) { return dir, nil },
		SecretStore: store,
		Env:         func(string) (string, bool) { return "", false },
		Now:         func() time.Time { return now },
		HTTPClient: fakeHTTPClient(func(r *http.Request) (*http.Response, error) {
			t.Fatalf("unexpected HTTP request: %s %s", r.Method, r.URL.String())
			return nil, nil
		}),
	}
	return dir, store, deps
}

func runCLI(t *testing.T, deps auth.Dependencies, args ...string) (string, string, error) {
	t.Helper()
	cmd := NewRootCommand(deps)
	var stdout, stderr bytes.Buffer
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return stdout.String(), stderr.String(), err
}

func TestAuthTokenPrintsRawSecretFromKeyringAndIgnoresStaleEnv(t *testing.T) {
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	_, _, deps := seedProfileCLI(t, map[string]struct {
		profile login.Profile
		secret  string
	}{
		"acme": {
			profile: login.Profile{
				APIURL:           "https://api.packagemaze.com/v1",
				PackageClientURL: endpoint.DefaultPackageClientURL,
				Organization:     "acme",
				ExpiresAt:        now.Add(time.Hour).Format(time.RFC3339),
			},
			secret: "pm_fresh_keyring_secret",
		},
	})
	deps.Env = func(key string) (string, bool) {
		if key == "MAZE_TOKEN" {
			return "pm_stale_env_secret", true
		}
		return "", false
	}

	// Works with explicit --org.
	stdout, stderr, err := runCLI(t, deps, "auth", "token", "--org", "acme")
	if err != nil {
		t.Fatalf("auth token --org acme failed: %v (stderr=%q)", err, stderr)
	}
	if stdout != "pm_fresh_keyring_secret\n" || stderr != "" {
		t.Fatalf("stdout=%q stderr=%q", stdout, stderr)
	}

	// Works with single-profile auto-selection when --org and --profile are omitted.
	stdout, _, err = runCLI(t, deps, "auth", "token")
	if err != nil || stdout != "pm_fresh_keyring_secret\n" {
		t.Fatalf("auth token auto = %q, %v", stdout, err)
	}

	// Works with --profile alone.
	stdout, _, err = runCLI(t, deps, "auth", "token", "--profile", "acme")
	if err != nil || stdout != "pm_fresh_keyring_secret\n" {
		t.Fatalf("auth token --profile = %q, %v", stdout, err)
	}

	// Works with --output-file and stays silent on stdout.
	tokenPath := t.TempDir() + "/token"
	stdout, stderr, err = runCLI(t, deps, "auth", "token", "--org", "acme", "--output-file", tokenPath)
	if err != nil || stdout != "" || stderr != "" {
		t.Fatalf("auth token --output-file: stdout=%q stderr=%q err=%v", stdout, stderr, err)
	}
	content, err := os.ReadFile(tokenPath)
	if err != nil || string(content) != "pm_fresh_keyring_secret" {
		t.Fatalf("token file = %q, err=%v", string(content), err)
	}
}

func TestAuthTokenRefusesExpiredOrOtherDomainProfile(t *testing.T) {
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	_, _, deps := seedProfileCLI(t, map[string]struct {
		profile login.Profile
		secret  string
	}{
		"expired": {
			profile: login.Profile{
				APIURL:           "https://api.packagemaze.com/v1",
				PackageClientURL: endpoint.DefaultPackageClientURL,
				Organization:     "acme",
				ExpiresAt:        now.Add(-time.Minute).Format(time.RFC3339),
			},
			secret: "pm_expired",
		},
		"staging": {
			profile: login.Profile{
				APIURL:           "https://api.staging.packagemaze.com/v1",
				PackageClientURL: "https://pkg.staging.packagemaze.com",
				Organization:     "beta",
				ExpiresAt:        now.Add(time.Hour).Format(time.RFC3339),
			},
			secret: "pm_staging",
		},
	})

	stdout, _, err := runCLI(t, deps, "auth", "token", "--profile", "expired")
	if err == nil || !strings.Contains(err.Error(), "expired") || stdout != "" {
		t.Fatalf("expired: stdout=%q err=%v", stdout, err)
	}

	stdout, _, err = runCLI(t, deps, "auth", "token", "--profile", "staging")
	if err == nil || !strings.Contains(err.Error(), "Package Client Domain") || stdout != "" {
		t.Fatalf("other domain: stdout=%q err=%v", stdout, err)
	}
}

func TestAuthEnvFormatsShellExportsSafely(t *testing.T) {
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	_, _, deps := seedProfileCLI(t, map[string]struct {
		profile login.Profile
		secret  string
	}{
		"acme": {
			profile: login.Profile{
				APIURL:           "https://api.packagemaze.com/v1",
				PackageClientURL: endpoint.DefaultPackageClientURL,
				Organization:     "acme",
				ExpiresAt:        now.Add(time.Hour).Format(time.RFC3339),
			},
			secret: `pm_tok'with\special`,
		},
	})

	cases := []struct {
		shell string
		want  string
	}{
		{"sh", "export MAZE_TOKEN='pm_tok'\\''with\\special'\n"},
		{"bash", "export MAZE_TOKEN='pm_tok'\\''with\\special'\n"},
		{"zsh", "export MAZE_TOKEN='pm_tok'\\''with\\special'\n"},
		{"fish", "set -gx MAZE_TOKEN 'pm_tok\\'with\\\\special'\n"},
		{"powershell", "$env:MAZE_TOKEN = 'pm_tok''with\\special'\n"},
	}
	for _, tc := range cases {
		stdout, _, err := runCLI(t, deps, "auth", "env", "--org", "acme", "--shell", tc.shell)
		if err != nil {
			t.Fatalf("shell=%s err=%v", tc.shell, err)
		}
		if stdout != tc.want {
			t.Fatalf("shell=%s got=%q want=%q", tc.shell, stdout, tc.want)
		}
	}

	if _, _, err := runCLI(t, deps, "auth", "env", "--org", "acme", "--shell", "csh"); err == nil {
		t.Fatal("expected unsupported shell error")
	}
}

func TestAuthLogoutRevokesTokenAndDeletesProfileAndKeyringEntries(t *testing.T) {
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	const secret = "pm_acme_logout_secret"
	dir, store, deps := seedProfileCLI(t, map[string]struct {
		profile login.Profile
		secret  string
	}{
		"acme": {
			profile: login.Profile{
				APIURL:           "https://api.packagemaze.com/v1",
				PackageClientURL: endpoint.DefaultPackageClientURL,
				Organization:     "acme",
				Feeds: []login.ProfileFeed{
					{ID: "f_pypi", Name: "pypi", ArtifactProtocol: "pypi", FeedBaseURL: "https://pkg.packagemaze.com/acme/pypi"},
				},
				ExpiresAt: now.Add(time.Hour).Format(time.RFC3339),
			},
			secret: secret,
		},
	})
	// Ensure MAZE_TOKEN env var is ignored during logout.
	deps.Env = func(key string) (string, bool) {
		if key == "MAZE_TOKEN" {
			return "pm_unrelated_env_secret", true
		}
		return "", false
	}
	var gotURL, gotAuth string
	deps.HTTPClient = fakeHTTPClient(func(r *http.Request) (*http.Response, error) {
		gotURL = r.URL.String()
		gotAuth = r.Header.Get("Authorization")
		return fakeHTTPResponse(http.StatusOK, `{"status":"revoked","token_id":"tok_1","revoked_at":"2026-11-20T12:00:01Z"}`), nil
	})

	stdout, stderr, err := runCLI(t, deps, "auth", "logout", "--org", "acme")
	if err != nil {
		t.Fatalf("auth logout failed: %v", err)
	}
	if gotURL != "https://api.packagemaze.com/v1/auth/token/revoke" || gotAuth != "Bearer "+secret {
		t.Fatalf("revoke request: url=%q auth=%q", gotURL, gotAuth)
	}
	if !strings.Contains(stdout, "Removed profile acme (Organization acme) and revoked its Token on PackageMaze.") {
		t.Fatalf("unexpected logout stdout: %q", stdout)
	}
	if stderr != "" {
		t.Fatalf("unexpected logout stderr on clean revoke: %q", stderr)
	}
	if strings.Contains(stdout, secret) || strings.Contains(stderr, secret) {
		t.Fatal("secret leaked in CLI output")
	}
	if _, err := store.Get(keystore.ProfileService, "acme"); !errors.Is(err, keystore.ErrNotFound) {
		t.Fatalf("profile secret remained in keyring after logout: %v", err)
	}
	if _, err := store.Get("https://pkg.packagemaze.com/acme/pypi/simple/", keystore.PyPIKeyringAccount); !errors.Is(err, keystore.ErrNotFound) {
		t.Fatalf("PyPI secret remained in keyring after logout: %v", err)
	}
	profiles, err := login.LoadProfiles(login.CredentialsPath(dir))
	if err != nil || len(profiles) != 0 {
		t.Fatalf("profiles after logout = %+v, %v", profiles, err)
	}
	content, _ := os.ReadFile(login.CredentialsPath(dir))
	if strings.Contains(string(content), secret) {
		t.Fatal("secret leaked into credentials.json")
	}
}

func TestAuthLogoutDegradesGracefullyWhenAlreadyRevokedUnsupportedOrOffline(t *testing.T) {
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	const secret = "pm_degrade_secret_never_printed"

	cases := []struct {
		name           string
		expiresAt      time.Time
		handler        func(*http.Request) (*http.Response, error)
		wantStdoutPart string
		wantStderrPart string
	}{
		{
			name:      "401 already revoked or invalid",
			expiresAt: now.Add(time.Hour),
			handler: func(*http.Request) (*http.Response, error) {
				return fakeHTTPResponse(http.StatusUnauthorized, `{"detail":{"code":"invalid_token","message":"PackageMaze rejected this Token.","recovery":"It may already be revoked, expired, invalid, or not eligible for self-revocation."}}`), nil
			},
			wantStdoutPart: "Removed profile acme (Organization acme) locally; PackageMaze rejected the Token",
			wantStderrPart: "PackageMaze rejected this Token.",
		},
		{
			name:      "401 locally expired",
			expiresAt: now.Add(-time.Minute),
			handler: func(*http.Request) (*http.Response, error) {
				return fakeHTTPResponse(http.StatusUnauthorized, `{"detail":{"code":"invalid_token","message":"PackageMaze rejected this Token."}}`), nil
			},
			wantStdoutPart: "Removed profile acme (Organization acme); its Token had already expired.",
			wantStderrPart: "it expired at",
		},
		{
			name:      "404 unsupported server",
			expiresAt: now.Add(time.Hour),
			handler: func(*http.Request) (*http.Response, error) {
				return fakeHTTPResponse(http.StatusNotFound, `{"detail":"Not Found"}`), nil
			},
			wantStdoutPart: "Removed profile acme (Organization acme) locally; its Token was not revoked on PackageMaze.",
			wantStderrPart: "does not support Token self-revocation yet",
		},
		{
			name:      "network offline active token",
			expiresAt: now.Add(time.Hour),
			handler: func(*http.Request) (*http.Response, error) {
				return nil, errors.New("dial tcp: connection refused for " + secret)
			},
			wantStdoutPart: "Removed profile acme (Organization acme) locally; its Token was not revoked on PackageMaze.",
			wantStderrPart: "revoke it in Organization settings",
		},
		{
			name:      "network offline already expired token",
			expiresAt: now.Add(-time.Hour),
			handler: func(*http.Request) (*http.Response, error) {
				return nil, errors.New("dial tcp: no such host")
			},
			wantStdoutPart: "Removed profile acme (Organization acme) locally; its Token was not revoked on PackageMaze.",
			wantStderrPart: "already expired at",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir, store, deps := seedProfileCLI(t, map[string]struct {
				profile login.Profile
				secret  string
			}{
				"acme": {
					profile: login.Profile{
						APIURL:           "https://api.packagemaze.com/v1",
						PackageClientURL: endpoint.DefaultPackageClientURL,
						Organization:     "acme",
						ExpiresAt:        tc.expiresAt.Format(time.RFC3339),
					},
					secret: secret,
				},
			})
			deps.HTTPClient = fakeHTTPClient(tc.handler)

			stdout, stderr, err := runCLI(t, deps, "auth", "logout")
			if err != nil {
				t.Fatalf("auth logout failed: %v (stderr=%q)", err, stderr)
			}
			if !strings.Contains(stdout, tc.wantStdoutPart) {
				t.Fatalf("stdout = %q, want substring %q", stdout, tc.wantStdoutPart)
			}
			if !strings.Contains(stderr, tc.wantStderrPart) {
				t.Fatalf("stderr = %q, want substring %q", stderr, tc.wantStderrPart)
			}
			if strings.Contains(stdout, secret) || strings.Contains(stderr, secret) {
				t.Fatalf("Token Secret leaked: stdout=%q stderr=%q", stdout, stderr)
			}
			if _, err := store.Get(keystore.ProfileService, "acme"); !errors.Is(err, keystore.ErrNotFound) {
				t.Fatalf("secret remained in keyring: %v", err)
			}
			profiles, err := login.LoadProfiles(login.CredentialsPath(dir))
			if err != nil || len(profiles) != 0 {
				t.Fatalf("profiles after logout = %+v, %v", profiles, err)
			}
		})
	}
}

func TestAuthLogoutAllRevokesAndRemovesEveryProfileDeterministically(t *testing.T) {
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	dir, store, deps := seedProfileCLI(t, map[string]struct {
		profile login.Profile
		secret  string
	}{
		"beta": {
			profile: login.Profile{
				APIURL:           "https://api.staging.packagemaze.com/v1",
				PackageClientURL: "https://pkg.staging.packagemaze.com",
				Organization:     "beta",
				Feeds:            []login.ProfileFeed{{ID: "f1", Name: "pypi", ArtifactProtocol: "pypi", FeedBaseURL: "https://pkg.packagemaze.com/shared/pypi"}},
				ExpiresAt:        now.Add(time.Hour).Format(time.RFC3339),
			},
			secret: "pm_beta_secret",
		},
		"acme": {
			profile: login.Profile{
				APIURL:           "https://api.packagemaze.com/v1",
				PackageClientURL: endpoint.DefaultPackageClientURL,
				Organization:     "acme",
				Feeds:            []login.ProfileFeed{{ID: "f1", Name: "pypi", ArtifactProtocol: "pypi", FeedBaseURL: "https://pkg.packagemaze.com/shared/pypi"}},
				ExpiresAt:        now.Add(time.Hour).Format(time.RFC3339),
			},
			secret: "pm_acme_secret",
		},
	})

	var calls []string
	deps.HTTPClient = fakeHTTPClient(func(r *http.Request) (*http.Response, error) {
		calls = append(calls, r.URL.Host+" "+r.Header.Get("Authorization"))
		if r.URL.Host == "api.staging.packagemaze.com" {
			return nil, errors.New("staging unreachable")
		}
		return fakeHTTPResponse(http.StatusOK, `{"status":"revoked","token_id":"tok_acme"}`), nil
	})

	stdout, stderr, err := runCLI(t, deps, "auth", "logout", "--all")
	if err != nil {
		t.Fatalf("auth logout --all failed: %v", err)
	}
	wantCalls := []string{
		"api.packagemaze.com Bearer pm_acme_secret",
		"api.staging.packagemaze.com Bearer pm_beta_secret",
	}
	if strings.Join(calls, "\n") != strings.Join(wantCalls, "\n") {
		t.Fatalf("revoke calls = %v, want %v", calls, wantCalls)
	}
	if !strings.Contains(stdout, "Removed profile acme (Organization acme) and revoked its Token on PackageMaze.") {
		t.Fatalf("stdout missing acme revoked line: %q", stdout)
	}
	if !strings.Contains(stdout, "Removed profile beta (Organization beta) locally; its Token was not revoked on PackageMaze.") {
		t.Fatalf("stdout missing beta local-only line: %q", stdout)
	}
	if !strings.Contains(stderr, "beta") || !strings.Contains(stderr, "staging unreachable") {
		t.Fatalf("stderr missing beta diagnostic: %q", stderr)
	}
	if strings.Contains(stdout+stderr, "pm_acme_secret") || strings.Contains(stdout+stderr, "pm_beta_secret") {
		t.Fatal("secret leaked in --all output")
	}
	if _, err := store.Get("https://pkg.packagemaze.com/shared/pypi/simple/", keystore.PyPIKeyringAccount); !errors.Is(err, keystore.ErrNotFound) {
		t.Fatalf("shared PyPI entry remained after --all: %v", err)
	}
	profiles, err := login.LoadProfiles(login.CredentialsPath(dir))
	if err != nil || len(profiles) != 0 {
		t.Fatalf("profiles after --all = %+v, %v", profiles, err)
	}
}

type failDeleteStore struct {
	*keystore.MemoryStore
	failAccount string
}

func (f *failDeleteStore) Delete(service, account string) error {
	if service == keystore.ProfileService && account == f.failAccount {
		return errors.New("keyring locked")
	}
	return f.MemoryStore.Delete(service, account)
}

func TestAuthLogoutAllContinuesRemainingProfilesOnPartialLocalFailure(t *testing.T) {
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	dir, memStore, deps := seedProfileCLI(t, map[string]struct {
		profile login.Profile
		secret  string
	}{
		"acme": {
			profile: login.Profile{APIURL: "https://api.packagemaze.com/v1", Organization: "acme", ExpiresAt: now.Add(time.Hour).Format(time.RFC3339)},
			secret:  "pm_acme_secret",
		},
		"beta": {
			profile: login.Profile{APIURL: "https://api.packagemaze.com/v1", Organization: "beta", ExpiresAt: now.Add(time.Hour).Format(time.RFC3339)},
			secret:  "pm_beta_secret",
		},
	})
	deps.SecretStore = &failDeleteStore{MemoryStore: memStore, failAccount: "acme"}
	revokedCount := 0
	deps.HTTPClient = fakeHTTPClient(func(*http.Request) (*http.Response, error) {
		revokedCount++
		return fakeHTTPResponse(http.StatusOK, `{"status":"revoked"}`), nil
	})

	stdout, stderr, err := runCLI(t, deps, "auth", "logout", "--all")
	if err == nil || !strings.Contains(err.Error(), "acme") {
		t.Fatalf("expected partial failure error naming acme, got %v", err)
	}
	if revokedCount != 2 {
		t.Fatalf("revokedCount = %d, want 2", revokedCount)
	}
	if !strings.Contains(stdout, "Removed profile beta (Organization beta) and revoked its Token on PackageMaze.") {
		t.Fatalf("beta should still have been removed cleanly: stdout=%q", stdout)
	}
	if !strings.Contains(stderr, "revoked Token for profile acme") {
		t.Fatalf("stderr should note acme was revoked server-side before local failure: %q", stderr)
	}
	profiles, loadErr := login.LoadProfiles(login.CredentialsPath(dir))
	if loadErr != nil {
		t.Fatal(loadErr)
	}
	if _, exists := profiles["beta"]; exists {
		t.Fatal("beta should have been removed despite acme failure")
	}
	if _, exists := profiles["acme"]; !exists {
		t.Fatal("acme should remain in credentials.json when keyring delete fails")
	}
}

func TestAuthLogoutSelectionValidationAndAllowInsecureLocalhost(t *testing.T) {
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)

	t.Run("all with zero profiles succeeds cleanly", func(t *testing.T) {
		_, _, deps := seedProfileCLI(t, nil)
		stdout, stderr, err := runCLI(t, deps, "auth", "logout", "--all")
		if err != nil {
			t.Fatalf("err = %v", err)
		}
		if stdout != "" || !strings.Contains(stderr, "No saved PackageMaze profiles found.") {
			t.Fatalf("stdout=%q stderr=%q", stdout, stderr)
		}
	})

	t.Run("flag conflict rejects before any request", func(t *testing.T) {
		_, _, deps := seedProfileCLI(t, map[string]struct {
			profile login.Profile
			secret  string
		}{
			"acme": {profile: login.Profile{APIURL: "https://api.packagemaze.com/v1", Organization: "acme"}, secret: "pm_secret"},
		})
		if _, _, err := runCLI(t, deps, "auth", "logout", "--all", "--org", "acme"); err == nil || !strings.Contains(err.Error(), "--all") {
			t.Fatalf("expected --all conflict error, got %v", err)
		}
		if _, _, err := runCLI(t, deps, "auth", "logout", "--all", "--profile", "acme"); err == nil || !strings.Contains(err.Error(), "--all") {
			t.Fatalf("expected --all conflict error, got %v", err)
		}
	})

	t.Run("profile selection errors and --profile match", func(t *testing.T) {
		dir, _, deps := seedProfileCLI(t, map[string]struct {
			profile login.Profile
			secret  string
		}{
			"acme-read":    {profile: login.Profile{APIURL: "https://api.packagemaze.com/v1", Organization: "acme", ExpiresAt: now.Add(time.Hour).Format(time.RFC3339)}, secret: "pm_read"},
			"acme-publish": {profile: login.Profile{APIURL: "https://api.packagemaze.com/v1", Organization: "acme", ExpiresAt: now.Add(time.Hour).Format(time.RFC3339)}, secret: "pm_publish"},
		})
		if _, _, err := runCLI(t, deps, "auth", "logout"); err == nil || !strings.Contains(err.Error(), "several saved profiles") {
			t.Fatalf("expected ambiguous profile error, got %v", err)
		}
		if _, _, err := runCLI(t, deps, "auth", "logout", "--org", "acme"); err == nil || !strings.Contains(err.Error(), "pass --profile") {
			t.Fatalf("expected org ambiguity error, got %v", err)
		}
		if _, _, err := runCLI(t, deps, "auth", "logout", "--org", "other", "--profile", "acme-read"); err == nil || !strings.Contains(err.Error(), "not other") {
			t.Fatalf("expected org mismatch error, got %v", err)
		}

		deps.HTTPClient = fakeHTTPClient(func(r *http.Request) (*http.Response, error) {
			if r.Header.Get("Authorization") != "Bearer pm_publish" {
				t.Fatalf("wrong token sent: %q", r.Header.Get("Authorization"))
			}
			return fakeHTTPResponse(http.StatusOK, `{"status":"revoked"}`), nil
		})
		stdout, stderr, err := runCLI(t, deps, "auth", "logout", "--profile", "acme-publish")
		if err != nil {
			t.Fatalf("auth logout --profile acme-publish failed: %v", err)
		}
		if !strings.Contains(stdout, "Removed profile acme-publish (Organization acme) and revoked its Token on PackageMaze.") || stderr != "" {
			t.Fatalf("stdout=%q stderr=%q", stdout, stderr)
		}
		profiles, _ := login.LoadProfiles(login.CredentialsPath(dir))
		if len(profiles) != 1 || profiles["acme-read"].Organization != "acme" {
			t.Fatalf("remaining profiles = %+v", profiles)
		}
	})

	t.Run("allow-insecure-localhost enables revoking localhost profile", func(t *testing.T) {
		_, _, deps := seedProfileCLI(t, map[string]struct {
			profile login.Profile
			secret  string
		}{
			"local": {
				profile: login.Profile{APIURL: "http://127.0.0.1:8787/v1", Organization: "acme", ExpiresAt: now.Add(time.Hour).Format(time.RFC3339)},
				secret:  "pm_local_secret",
			},
		})
		called := false
		deps.HTTPClient = fakeHTTPClient(func(r *http.Request) (*http.Response, error) {
			called = true
			if r.URL.String() != "http://127.0.0.1:8787/v1/auth/token/revoke" {
				t.Fatalf("url = %q", r.URL.String())
			}
			return fakeHTTPResponse(http.StatusOK, `{"status":"revoked"}`), nil
		})
		stdout, stderr, err := runCLI(t, deps, "auth", "logout", "--profile", "local", "--allow-insecure-localhost")
		if err != nil || !called {
			t.Fatalf("called=%v err=%v", called, err)
		}
		if !strings.Contains(stdout, "revoked its Token on PackageMaze") || stderr != "" {
			t.Fatalf("stdout=%q stderr=%q", stdout, stderr)
		}
	})
}
