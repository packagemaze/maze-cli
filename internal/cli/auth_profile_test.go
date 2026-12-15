package cli

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/packagemaze/maze-cli/internal/auth"
	"github.com/packagemaze/maze-cli/internal/endpoint"
	"github.com/packagemaze/maze-cli/internal/keystore"
	"github.com/packagemaze/maze-cli/internal/login"
)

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

func TestAuthLogoutDeletesProfileAndKeyringEntries(t *testing.T) {
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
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
			secret: "pm_acme_logout_secret",
		},
	})

	stdout, _, err := runCLI(t, deps, "auth", "logout", "--org", "acme")
	if err != nil {
		t.Fatalf("auth logout failed: %v", err)
	}
	if !strings.Contains(stdout, "Removed profile acme") {
		t.Fatalf("unexpected logout stdout: %q", stdout)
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
	if strings.Contains(string(content), "pm_acme_logout_secret") {
		t.Fatal("secret leaked into credentials.json")
	}
}
