package cli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/packagemaze/maze-cli/internal/api"
	"github.com/packagemaze/maze-cli/internal/auth"
	"github.com/packagemaze/maze-cli/internal/endpoint"
	"github.com/packagemaze/maze-cli/internal/login"
	"github.com/packagemaze/maze-cli/internal/subprocess"
)

func runAuthExecTest(
	t *testing.T,
	deps auth.Dependencies,
	execDeps execDependencies,
	args ...string,
) (string, string, error) {
	t.Helper()
	cmd := newAuthExecCommand(deps, execDeps)
	var stdout, stderr bytes.Buffer
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return stdout.String(), stderr.String(), err
}

func noopSignals() (<-chan os.Signal, func()) {
	return make(chan os.Signal), func() {}
}

func TestAuthExecInjectsOnlyMazeTokenAndClearsOIDCEnv(t *testing.T) {
	exchanger := &recordingExchanger{}
	var gotSpec subprocess.Spec
	execDeps := execDependencies{
		Environ: func() []string {
			return []string{
				"PATH=/usr/bin",
				"MAZE_OIDC_TOKEN=oidc-secret",
				"MAZE_IDENTITY_TOKEN=id-secret",
				"PACKAGEMAZE_OIDC_TOKEN=legacy-secret",
				"MAZE_TOKEN=stale-token",
				"MAZE_TOKEN_FILE=/tmp/stale-token",
			}
		},
		Signals: noopSignals,
		Run: func(spec subprocess.Spec, _ <-chan os.Signal) (int, error) {
			gotSpec = spec
			return 0, nil
		},
	}

	stdout, stderr, err := runAuthExecTest(
		t,
		auth.Dependencies{
			Env:       mapLookup(map[string]string{"MAZE_OIDC_TOKEN": "oidc-secret"}),
			Exchanger: exchanger,
		},
		execDeps,
		"--provider", "manual",
		"--feed", "your-org/npm",
		"--purpose", "install",
		"--", "npm", "ci",
	)
	if err != nil {
		t.Fatalf("unexpected error: %v (stderr=%q)", err, stderr)
	}
	if stdout != "" || stderr != "" {
		t.Fatalf("expected silent output, got stdout=%q stderr=%q", stdout, stderr)
	}
	if gotSpec.Path != "npm" || strings.Join(gotSpec.Args, " ") != "ci" {
		t.Fatalf("spec = %#v", gotSpec)
	}
	envMap := map[string]string{}
	for _, entry := range gotSpec.Env {
		k, v, _ := strings.Cut(entry, "=")
		envMap[k] = v
	}
	if envMap["MAZE_TOKEN"] != "maze_ci_real" {
		t.Fatalf("MAZE_TOKEN = %q", envMap["MAZE_TOKEN"])
	}
	for _, cleared := range []string{"MAZE_OIDC_TOKEN", "MAZE_IDENTITY_TOKEN", "PACKAGEMAZE_OIDC_TOKEN", "MAZE_TOKEN_FILE"} {
		if _, exists := envMap[cleared]; exists {
			t.Fatalf("%s was not cleared", cleared)
		}
	}
	for _, forbidden := range []string{"NPM_CONFIG_USERCONFIG", "PIP_INDEX_URL", "UV_DEFAULT_INDEX", "HEX_HOME", "MAVEN_ARGS", "RestoreConfigFile"} {
		if _, exists := envMap[forbidden]; exists {
			t.Fatalf("protocol-specific env %s must not be set", forbidden)
		}
	}
}

func TestAuthExecSupportsSavedLocalProfileAndTokenFile(t *testing.T) {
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
			secret: "pm_local_keyring_token",
		},
	})

	var tokenFilePath string
	var tokenFileContent string
	execDeps := execDependencies{
		Environ: func() []string { return []string{"PATH=/usr/bin"} },
		Signals: noopSignals,
		Run: func(spec subprocess.Spec, _ <-chan os.Signal) (int, error) {
			for _, entry := range spec.Env {
				k, v, _ := strings.Cut(entry, "=")
				if k == "MAZE_TOKEN_FILE" {
					tokenFilePath = v
					data, err := os.ReadFile(v)
					if err != nil {
						return 1, err
					}
					tokenFileContent = string(data)
				}
			}
			return 0, nil
		},
	}

	stdout, stderr, err := runAuthExecTest(
		t,
		deps,
		execDeps,
		"--org", "acme",
		"--token-file",
		"--", "docker", "build", ".",
	)
	if err != nil {
		t.Fatalf("unexpected error: %v (stderr=%q)", err, stderr)
	}
	if strings.Contains(stdout+stderr, "pm_local_keyring_token") {
		t.Fatalf("token leaked into output")
	}
	if tokenFilePath == "" || tokenFileContent != "pm_local_keyring_token" {
		t.Fatalf("tokenFilePath=%q content=%q", tokenFilePath, tokenFileContent)
	}
	if _, err := os.Stat(filepath.Dir(tokenFilePath)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("temporary token directory was not cleaned up: %v", err)
	}
}

func TestAuthExecRejectsInvalidFlagCombinationsAndPropagatesExitCode(t *testing.T) {
	execDeps := execDependencies{
		Environ: func() []string { return nil },
		Signals: noopSignals,
		Run: func(subprocess.Spec, <-chan os.Signal) (int, error) {
			return 42, nil
		},
	}

	if _, _, err := runAuthExecTest(t, auth.Dependencies{Env: mapLookup(nil)}, execDeps, "--org", "acme"); err == nil || !strings.Contains(err.Error(), "needs a command") {
		t.Fatalf("expected missing command error, got %v", err)
	}
	if _, _, err := runAuthExecTest(t, auth.Dependencies{Env: mapLookup(nil)}, execDeps, "--org", "acme", "--feed", "acme/npm", "--purpose", "install", "--", "true"); err == nil || !strings.Contains(err.Error(), "not both") {
		t.Fatalf("expected conflicting mode error, got %v", err)
	}
	if _, _, err := runAuthExecTest(t, auth.Dependencies{Env: mapLookup(nil)}, execDeps, "--format", "json", "--org", "acme", "--", "true"); err == nil || !strings.Contains(err.Error(), "--format does not apply") {
		t.Fatalf("expected --format refusal, got %v", err)
	}

	_, _, err := runAuthExecTest(
		t,
		auth.Dependencies{
			Env:       mapLookup(map[string]string{"MAZE_OIDC_TOKEN": "oidc"}),
			Exchanger: &recordingExchanger{},
		},
		execDeps,
		"--provider", "manual",
		"--feed", "your-org/npm",
		"--purpose", "install",
		"--", "false",
	)
	var exitErr *ExitError
	if !errors.As(err, &exitErr) || exitErr.Code != 42 {
		t.Fatalf("err = %v, want ExitError(42)", err)
	}

	// Ensure unused api import is unnecessary by keeping exchanger typed cleanly.
	var _ api.CITokenRequest
}
