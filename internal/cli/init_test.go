package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/packagemaze/maze-cli/internal/auth"
	"github.com/packagemaze/maze-cli/internal/doctor"
	"github.com/packagemaze/maze-cli/internal/initcmd"
	"github.com/packagemaze/maze-cli/internal/login"
	publishcmd "github.com/packagemaze/maze-cli/internal/publish"
)

func TestInitCommandSignedInTextAndJSON(t *testing.T) {
	mockLogin := func(_ context.Context, cfg login.Config, _ login.Dependencies) (login.Result, error) {
		return login.Result{
			Organization:      login.Organization{ID: "org_1", Name: "Acme Corp", Slug: cfg.Organization},
			Profile:           cfg.Organization,
			UserLogin:         "alice",
			KeyringName:       "macOS Keychain",
			NativePyPIKeyring: true,
			Feeds: []login.ProfileFeed{
				{ID: "feed_pypi", Name: "pypi", ArtifactProtocol: "pypi", FeedBaseURL: "https://pkg.packagemaze.com/acme/pypi"},
			},
		}, nil
	}

	t.Run("text mode prints concise signed-in summary to stdout and next steps to stderr", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		cmd := NewRootCommandWithAllDependencies(
			auth.Dependencies{Env: func(string) (string, bool) { return "", false }},
			publishcmd.DefaultDependencies(),
			doctor.Dependencies{},
			initcmd.Dependencies{RunLogin: mockLogin},
		)
		cmd.SetOut(&stdout)
		cmd.SetErr(&stderr)
		cmd.SetArgs([]string{"init", "--org", "acme"})

		if err := cmd.Execute(); err != nil {
			t.Fatalf("Execute failed: %v", err)
		}
		if got := stdout.String(); got != "Signed in as alice · Acme Corp\n" {
			t.Fatalf("unexpected stdout: %q", got)
		}
		if !strings.Contains(stderr.String(), "maze auth env --org acme") {
			t.Fatalf("expected next steps on stderr, got %q", stderr.String())
		}
	})

	t.Run("json mode emits structured JSON to stdout", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		cmd := NewRootCommandWithAllDependencies(
			auth.Dependencies{Env: func(string) (string, bool) { return "", false }},
			publishcmd.DefaultDependencies(),
			doctor.Dependencies{},
			initcmd.Dependencies{RunLogin: mockLogin},
		)
		cmd.SetOut(&stdout)
		cmd.SetErr(&stderr)
		cmd.SetArgs([]string{"init", "--org", "acme", "--json"})

		if err := cmd.Execute(); err != nil {
			t.Fatalf("Execute failed: %v", err)
		}
		var payload map[string]any
		if err := json.Unmarshal(stdout.Bytes(), &payload); err != nil {
			t.Fatalf("stdout not valid JSON: %v (%q)", err, stdout.String())
		}
		if payload["status"] != "signed_in" || payload["user_login"] != "alice" {
			t.Fatalf("unexpected JSON payload: %+v", payload)
		}
	})
}

func TestInitCommandExitCodes(t *testing.T) {
	t.Run("CI exits 2 with JSON payload", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		cmd := NewRootCommandWithAllDependencies(
			auth.Dependencies{Env: func(key string) (string, bool) {
				if key == "CI" {
					return "true", true
				}
				return "", false
			}},
			publishcmd.DefaultDependencies(),
			doctor.Dependencies{},
			initcmd.Dependencies{},
		)
		cmd.SetOut(&stdout)
		cmd.SetErr(&stderr)
		cmd.SetArgs([]string{"init", "--json"})

		err := cmd.Execute()
		var exitErr *ExitError
		if !errors.As(err, &exitErr) || exitErr.Code != 2 {
			t.Fatalf("expected ExitError(2), got %v", err)
		}
		if !strings.Contains(stdout.String(), `"status":"ci_not_supported"`) {
			t.Fatalf("expected ci_not_supported JSON on stdout, got %q", stdout.String())
		}
	})

	t.Run("timeout exits 75", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		cmd := NewRootCommandWithAllDependencies(
			auth.Dependencies{Env: func(string) (string, bool) { return "", false }},
			publishcmd.DefaultDependencies(),
			doctor.Dependencies{},
			initcmd.Dependencies{
				RunLogin: func(context.Context, login.Config, login.Dependencies) (login.Result, error) {
					return login.Result{}, login.ErrExpired
				},
			},
		)
		cmd.SetOut(&stdout)
		cmd.SetErr(&stderr)
		cmd.SetArgs([]string{"init", "--org", "acme"})

		err := cmd.Execute()
		var exitErr *ExitError
		if !errors.As(err, &exitErr) || exitErr.Code != 75 {
			t.Fatalf("expected ExitError(75), got %v", err)
		}
		if stdout.Len() != 0 {
			t.Fatalf("expected empty stdout on text timeout, got %q", stdout.String())
		}
		if !strings.Contains(stderr.String(), "Timed out") {
			t.Fatalf("expected timeout message on stderr, got %q", stderr.String())
		}
	})
}
