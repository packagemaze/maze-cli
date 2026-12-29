package cli

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/packagemaze/maze-cli/internal/auth"
)

const nugetFeedResponse = `{"artifact_protocol":"nuget","build_number":7,"build_url":"https://www.packagemaze.com/acme/builds/7","expires_at":"2026-11-10T10:00:00Z","feed":"acme/nuget","feed_base_url":"https://pkg.packagemaze.com/acme/nuget","purpose":"install","scopes":["read"],"token":"` + execToken + `","token_type":"Bearer"}`

func TestAuthExecConfiguresANuGetFeedAndCleansUp(t *testing.T) {
	h := newExecHarness(t, nugetFeedResponse)
	h.inherited = []string{"RestoreSources=https://other.example/index.json", "nuget_api_key=other"}
	h.inspect = func(env map[string]string) {
		path := env["RestoreConfigFile"]
		content, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("the NuGet.Config does not exist while the command runs: %v", err)
		}
		if !strings.Contains(string(content), `"https://pkg.packagemaze.com/acme/nuget/v3/index.json"`) || strings.Contains(string(content), execToken) {
			t.Errorf("NuGet.Config = %s", content)
		}
		if runtime.GOOS != "windows" && (fileMode(t, path) != 0o600 || fileMode(t, filepath.Dir(path)) != 0o700) {
			t.Errorf("file %v, dir %v", fileMode(t, path), fileMode(t, filepath.Dir(path)))
		}
	}
	stdout, stderr, err := h.execute("--feed", "acme/nuget", "--purpose", "install", "--verbose", "--", "dotnet", "restore")
	if err != nil {
		t.Fatalf("err = %v\nstderr: %s", err, stderr)
	}
	env := h.child.env
	if env["MAZE_TOKEN"] != execToken || !strings.Contains(env["NuGetPackageSourceCredentials_packagemaze"], execToken) {
		t.Errorf("env = %v", env)
	}
	for _, name := range []string{"RestoreSources", "nuget_api_key", "NUGET_API_KEY"} {
		if _, inherited := env[name]; inherited {
			t.Errorf("the command has %s", name)
		}
	}
	if stdout != "" || strings.Contains(stderr, execToken) || !strings.Contains(stderr, "RestoreConfigFile") {
		t.Errorf("stdout = %q, stderr = %q", stdout, stderr)
	}
	if strings.Contains(strings.Join(h.child.spec.Args, " "), execToken) {
		t.Error("the Token reached the command line")
	}
	h.assertWorkspaceRemoved()
}

func TestAuthExecRefusesANuGetFeedItCannotTrust(t *testing.T) {
	for url, want := range map[string]string{
		"http://pkg.packagemaze.com/acme/nuget":                "must use https",
		"https://pkg.packagemaze.com/acme/nuget/v3/index.json": "not a NuGet Feed URL",
	} {
		h := newExecHarness(t, strings.Replace(nugetFeedResponse, "https://pkg.packagemaze.com/acme/nuget", url, 1))
		_, _, err := h.execute("--feed", "acme/nuget", "--purpose", "install", "--", "dotnet", "restore")
		if err == nil || !strings.Contains(err.Error(), want) || h.child != nil {
			t.Errorf("%s: err = %v, ran = %v", url, err, h.child != nil)
		}
		if entries, err := os.ReadDir(h.root); err != nil || len(entries) != 0 {
			t.Errorf("%s: left %v, err = %v", url, entries, err)
		}
	}
}

// Plain http is for a local server only, with --allow-insecure-localhost,
// which the harness passes.
func TestAuthExecAcceptsAnHTTPNuGetFeedOnLocalhost(t *testing.T) {
	h := newExecHarness(t, strings.Replace(nugetFeedResponse, "https://pkg.packagemaze.com", feedOrigin, 1))
	h.inspect = func(env map[string]string) {
		content, err := os.ReadFile(env["RestoreConfigFile"])
		if err != nil || !strings.Contains(string(content), `value="http://127.0.0.1:`) || strings.Contains(string(content), "allowInsecureConnections") {
			t.Errorf("NuGet.Config = %s, err = %v", content, err)
		}
	}
	if _, stderr, err := h.execute("--feed", "acme/nuget", "--purpose", "install", "--", "dotnet", "restore"); err != nil {
		t.Fatalf("err = %v\nstderr: %s", err, stderr)
	}
	h.assertWorkspaceRemoved()
}

func TestAuthDockerBundleCreatesANuGetBundle(t *testing.T) {
	response := nugetFeedResponse
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(writer, response)
	}))
	defer server.Close()
	run := func(args ...string) (string, string, error) {
		command := NewRootCommand(auth.Dependencies{
			HTTPClient: server.Client(),
			Env:        mapLookup(map[string]string{"MAZE_OIDC_TOKEN": "platform-identity"}),
		})
		var stdout, stderr bytes.Buffer
		command.SetOut(&stdout)
		command.SetErr(&stderr)
		command.SetArgs(append([]string{"auth", "docker-bundle", "--api-url", server.URL, "--allow-insecure-localhost", "--feed", "acme/nuget"}, args...))
		err := command.Execute()
		return stdout.String(), stderr.String(), err
	}
	for requested, want := range map[string]string{"": "packagemaze_nuget", "packagemaze_nuget_app": "packagemaze_nuget_app"} {
		dir := t.TempDir()
		stdout, stderr, err := run("--output-dir", dir, "--secret-id", requested, "--verbose")
		if err != nil || !strings.Contains(stdout, `"secret_id": "`+want+`"`) || strings.Contains(stdout+stderr, execToken) {
			t.Fatalf("stdout = %s\nstderr = %s\nerr = %v", stdout, stderr, err)
		}
		files, err := filepath.Glob(filepath.Join(dir, "packagemaze-nuget.*"))
		if err != nil || len(files) != 1 {
			t.Fatalf("bundles = %v, err = %v", files, err)
		}
		if script, err := os.ReadFile(files[0]); err != nil || !strings.Contains(string(script), "RestoreConfigFile") {
			t.Errorf("script = %s, err = %v", script, err)
		}
	}
	response = strings.Replace(nugetFeedResponse, "https://pkg", "http://pkg", 1)
	dir := t.TempDir()
	_, _, err := run("--output-dir", dir)
	if entries, readErr := os.ReadDir(dir); err == nil || !strings.Contains(err.Error(), "must use https") || readErr != nil || len(entries) != 0 {
		t.Errorf("plain http: err = %v, left %v, %v", err, entries, readErr)
	}
}
