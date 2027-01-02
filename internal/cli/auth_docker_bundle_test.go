package cli

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/packagemaze/maze-cli/internal/auth"
)

func TestAuthDockerBundleCreatesNPMBundleAndNeverPrintsToken(t *testing.T) {
	const mintedToken = "pm_docker_secret_npm_123"
	var seenPurpose, seenFeed string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/auth/workload-token" {
			http.NotFound(w, r)
			return
		}
		var req struct {
			Feed    string `json:"feed"`
			Purpose string `json:"purpose"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode request: %v", err)
		}
		seenFeed = req.Feed
		seenPurpose = req.Purpose
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"token":"` + mintedToken + `","expires_at":"2026-12-19T12:00:00Z","token_type":"Bearer","feed":"acme/npm","feed_base_url":"https://pkg.packagemaze.com/acme/npm","artifact_protocol":"npm","exchange_purpose":"docker-build","scopes":["feed:read"]}`))
	}))
	defer server.Close()

	outputDir := t.TempDir()
	var stdout, stderr bytes.Buffer
	deps := auth.Dependencies{
		HTTPClient: server.Client(),
		Env: func(key string) (string, bool) {
			if key == "MAZE_OIDC_TOKEN" {
				return "oidc-jwt-value", true
			}
			return "", false
		},
	}
	cmd := NewRootCommand(deps)
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.SetArgs([]string{
		"auth", "docker-bundle",
		"--api-url", server.URL + "/v1",
		"--allow-insecure-localhost",
		"--feed", "acme/npm",
		"--output-dir", outputDir,
		"--verbose",
	})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("Execute failed: %v\nstderr: %s", err, stderr.String())
	}
	if seenFeed != "acme/npm" || seenPurpose != "docker-build" {
		t.Fatalf("exchange request = (%q, %q), want (acme/npm, docker-build)", seenFeed, seenPurpose)
	}
	if strings.Contains(stdout.String(), mintedToken) || strings.Contains(stderr.String(), mintedToken) {
		t.Fatalf("token secret leaked to stdout/stderr:\nstdout=%s\nstderr=%s", stdout.String(), stderr.String())
	}

	var out struct {
		SecretID         string `json:"secret_id"`
		SecretPath       string `json:"secret_path"`
		SecretArgs       string `json:"secret_args"`
		SecretFiles      string `json:"secret_files"`
		Feed             string `json:"feed"`
		FeedBaseURL      string `json:"feed_base_url"`
		ArtifactProtocol string `json:"artifact_protocol"`
		ExpiresAt        string `json:"expires_at"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
		t.Fatalf("invalid JSON output: %v\n%s", err, stdout.String())
	}
	if out.SecretID != "packagemaze_npm" || out.ArtifactProtocol != "npm" || out.Feed != "acme/npm" {
		t.Fatalf("unexpected JSON output: %+v", out)
	}
	content, err := os.ReadFile(out.SecretPath)
	if err != nil {
		t.Fatalf("read secret file: %v", err)
	}
	if !strings.Contains(string(content), mintedToken) ||
		!strings.Contains(string(content), "NPM_CONFIG_USERCONFIG") ||
		!strings.Contains(string(content), "replace-registry-host=npmjs") ||
		strings.Contains(string(content), "replace-registry-host=always") {
		t.Fatalf("unexpected bundle script:\n%s", string(content))
	}
}

func TestAuthDockerBundleShellOutputAndPyPIProtocol(t *testing.T) {
	const mintedToken = "pm_docker_secret_pypi_456"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"token":"` + mintedToken + `","expires_at":"2026-12-19T12:00:00Z","token_type":"Bearer","feed":"acme/pypi","feed_base_url":"https://pkg.packagemaze.com/acme/pypi","artifact_protocol":"pypi","exchange_purpose":"docker-build","scopes":["feed:read"]}`))
	}))
	defer server.Close()

	runnerTemp := t.TempDir()
	var stdout, stderr bytes.Buffer
	deps := auth.Dependencies{
		HTTPClient: server.Client(),
		Env: func(key string) (string, bool) {
			switch key {
			case "MAZE_OIDC_TOKEN":
				return "oidc-jwt-value", true
			case "RUNNER_TEMP":
				return runnerTemp, true
			default:
				return "", false
			}
		},
	}
	cmd := NewRootCommand(deps)
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.SetArgs([]string{
		"auth", "docker-bundle",
		"--api-url", server.URL + "/v1",
		"--allow-insecure-localhost",
		"--feed", "acme/pypi",
		"--secret-id", "packagemaze_pypi_app",
		"--format", "shell",
	})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("Execute failed: %v\nstderr: %s", err, stderr.String())
	}
	text := stdout.String()
	if strings.Contains(text, mintedToken) {
		t.Fatalf("token secret leaked to shell output:\n%s", text)
	}
	for _, want := range []string{
		"export MAZE_DOCKER_SECRET_ID='packagemaze_pypi_app'",
		"export MAZE_DOCKER_SECRET_PATH='" + runnerTemp,
		"export MAZE_ARTIFACT_PROTOCOL='pypi'",
		"export MAZE_FEED='acme/pypi'",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("shell output missing %q:\n%s", want, text)
		}
	}
}

func TestAuthDockerBundleRejectsMultipleFeedsAndBadSecretID(t *testing.T) {
	cmd := NewRootCommand(auth.Dependencies{})
	cmd.SetArgs([]string{
		"auth", "docker-bundle",
		"--feed", "acme/npm",
		"--feed", "acme/pypi",
	})
	if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "exactly one --feed") {
		t.Fatalf("expected single-feed error, got %v", err)
	}
}
