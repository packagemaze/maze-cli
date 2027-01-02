package cli

import (
	"bytes"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/packagemaze/maze-cli/internal/auth"
)

const mavenFeedResponse = `{"artifact_protocol":"maven","build_number":7,"build_url":"https://www.packagemaze.com/acme/builds/7","expires_at":"2026-11-10T10:00:00Z","feed":"acme/jvm","feed_base_url":"https://pkg.packagemaze.com/acme/jvm","purpose":"install","scopes":["read"],"token":"` + execToken + `","token_type":"Bearer"}`

func TestAuthExecConfiguresAMavenFeedAndCleansUp(t *testing.T) {
	h := newExecHarness(t, mavenFeedResponse)
	h.inherited = []string{"MAVEN_ARGS=-T 4", "COURSIER_CREDENTIALS=other.example user:secret"}
	h.inspect = func(env map[string]string) {
		if !strings.HasSuffix(env["MAVEN_ARGS"], " -T 4") {
			t.Errorf("MAVEN_ARGS = %s", env["MAVEN_ARGS"])
		}
		settings := strings.Fields(env["MAVEN_ARGS"])[1]
		address, err := url.Parse(env["COURSIER_CREDENTIALS"])
		if err != nil {
			t.Fatal(err)
		}
		credentials := address.Path
		if runtime.GOOS == "windows" {
			credentials = strings.TrimPrefix(credentials, "/")
		}
		for path, holdsToken := range map[string]bool{settings: false, credentials: true, env["COURSIER_MIRRORS"]: false} {
			content, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("a file does not exist while the command runs: %v", err)
			}
			if strings.Contains(string(content), execToken) != holdsToken {
				t.Errorf("%s = %s", path, content)
			}
			if runtime.GOOS != "windows" && (fileMode(t, path) != 0o600 || fileMode(t, filepath.Dir(path)) != 0o700) {
				t.Errorf("%s: file %v, dir %v", path, fileMode(t, path), fileMode(t, filepath.Dir(path)))
			}
		}
	}
	stdout, stderr, err := h.execute("--feed", "acme/jvm", "--purpose", "install", "--verbose", "--", "mvn", "verify")
	if err != nil {
		t.Fatalf("err = %v\nstderr: %s", err, stderr)
	}
	if h.child.env["MAZE_TOKEN"] != execToken || h.child.env["COURSIER_REPOSITORIES"] != "https://pkg.packagemaze.com/acme/jvm" {
		t.Errorf("env = %v", h.child.env)
	}
	argv := append([]string{h.child.spec.Path}, h.child.spec.Args...)
	if strings.Join(argv, " ") != "mvn verify" || stdout != "" || strings.Contains(stderr, execToken) || !strings.Contains(stderr, "MAVEN_ARGS") {
		t.Errorf("argv = %v, stdout = %q, stderr = %q", argv, stdout, stderr)
	}
	h.assertWorkspaceRemoved()
}

func TestAuthExecAddsTheInitScriptToAGradleCommand(t *testing.T) {
	h := newExecHarness(t, mavenFeedResponse)
	h.inspect = func(env map[string]string) {
		if content, err := os.ReadFile(env["MAZE_GRADLE_INIT_SCRIPT"]); err != nil || strings.Contains(string(content), execToken) {
			t.Errorf("init script = %s, err = %v", content, err)
		}
	}
	_, stderr, err := h.execute("--feed", "acme/jvm", "--purpose", "install", "--", "./gradlew", "build")
	if err != nil {
		t.Fatal(err)
	}
	args := h.child.spec.Args
	if h.child.spec.Path != "./gradlew" || len(args) != 3 || args[0] != "--init-script" || args[1] != h.child.env["MAZE_GRADLE_INIT_SCRIPT"] || args[2] != "build" {
		t.Errorf("argv = %s %v", h.child.spec.Path, args)
	}
	if stderr != "" || strings.Contains(strings.Join(args, " "), execToken) {
		t.Errorf("stderr = %q, args = %v", stderr, args)
	}
	h.assertWorkspaceRemoved()
}

func TestAuthExecLeavesThePublishTokenToTheCommand(t *testing.T) {
	const publishToken = "maze_ci_publish_secret"
	h := newExecHarness(t, mavenFeedResponse)
	h.inherited = []string{"MAZE_PUBLISH_TOKEN=" + publishToken}
	h.inspect = func(map[string]string) {
		err := filepath.WalkDir(h.root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() {
				return err
			}
			content, err := os.ReadFile(path)
			if strings.Contains(string(content), publishToken) {
				t.Errorf("%s holds the publish Token", path)
			}
			return err
		})
		if err != nil {
			t.Error(err)
		}
	}
	stdout, stderr, err := h.execute("--feed", "acme/jvm", "--purpose", "install", "--verbose", "--", "mvn", "deploy")
	if err != nil {
		t.Fatal(err)
	}
	if h.child.env["MAZE_PUBLISH_TOKEN"] != publishToken || h.child.env["MAZE_TOKEN"] != execToken {
		t.Errorf("env = %v", h.child.env)
	}
	if strings.Contains(stdout+stderr+strings.Join(h.child.spec.Args, " "), publishToken) {
		t.Errorf("the publish Token is shown: stdout = %q, stderr = %q, args = %v", stdout, stderr, h.child.spec.Args)
	}
	h.assertWorkspaceRemoved()
}

func TestAuthExecRefusesToRunMavenInsecurely(t *testing.T) {
	for _, test := range []struct {
		feedURL string
		args    []string
		want    string
	}{
		{"http://pkg.packagemaze.com/acme/jvm", []string{"mvn", "verify"}, "must use https"},
		{"https://pkg.packagemaze.com/acme/jvm", []string{"mvn", "-Dmaven.wagon.http.ssl.insecure=true", "verify"}, "maven.wagon.http.ssl.insecure"},
		{"https://pkg.packagemaze.com/acme/jvm", []string{"sh", "-c", "mvn -Daether.transport.https.securityMode=insecure"}, "aether.transport.https.securityMode"},
	} {
		h := newExecHarness(t, strings.Replace(mavenFeedResponse, "https://pkg.packagemaze.com/acme/jvm", test.feedURL, 1))
		_, _, err := h.execute(append([]string{"--feed", "acme/jvm", "--purpose", "install", "--"}, test.args...)...)
		if err == nil || !strings.Contains(err.Error(), test.want) || h.child != nil {
			t.Errorf("%v: err = %v, ran = %v", test.args, err, h.child != nil)
		}
		if entries, err := os.ReadDir(h.root); err != nil || len(entries) != 0 {
			t.Errorf("%v: left %v, err = %v", test.args, entries, err)
		}
	}
}

func TestAuthDockerBundleCreatesAMavenBundle(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(writer, mavenFeedResponse)
	}))
	defer server.Close()
	command := NewRootCommand(auth.Dependencies{
		HTTPClient: server.Client(),
		Env:        mapLookup(map[string]string{"MAZE_OIDC_TOKEN": "platform-identity"}),
	})
	var stdout, stderr bytes.Buffer
	command.SetOut(&stdout)
	command.SetErr(&stderr)
	command.SetArgs([]string{"auth", "docker-bundle", "--api-url", server.URL, "--allow-insecure-localhost", "--feed", "acme/jvm", "--output-dir", t.TempDir(), "--verbose"})
	if err := command.Execute(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout.String(), `"secret_id": "packagemaze_maven"`) || strings.Contains(stdout.String()+stderr.String(), execToken) {
		t.Errorf("stdout = %s\nstderr = %s", &stdout, &stderr)
	}
}

func TestAuthExecEnablesPreemptiveBasicAuthOnlyOverHTTPSAndIsolatesOtherRepositories(t *testing.T) {
	// HTTPS Feed enables scoped pre-emptive Basic Auth for packagemaze only.
	httpsHarness := newExecHarness(t, mavenFeedResponse)
	httpsHarness.inspect = func(env map[string]string) {
		args := env["MAVEN_ARGS"]
		if !strings.Contains(args, "-Daether.connector.http.preemptiveAuth.packagemaze=true") ||
			!strings.Contains(args, "-Daether.transport.http.preemptiveAuth.packagemaze=true") {
			t.Errorf("HTTPS MAVEN_ARGS missing scoped preemptiveAuth: %s", args)
		}
		if strings.Contains(args, "-Daether.connector.http.preemptiveAuth=true") ||
			strings.Contains(args, "-Daether.transport.http.preemptiveAuth=true") {
			t.Errorf("HTTPS MAVEN_ARGS enabled unscoped preemptiveAuth: %s", args)
		}
		settingsPath := strings.Fields(args)[1]
		settings, err := os.ReadFile(settingsPath)
		if err != nil {
			t.Fatal(err)
		}
		// Only server ID "packagemaze" receives MAZE_TOKEN; no other repository ID
		// (such as "central" or a second repository) has credentials or legacy XML.
		if strings.Count(string(settings), "${env.MAZE_TOKEN}") != 1 ||
			strings.Contains(string(settings), "<id>central</id>") ||
			strings.Contains(string(settings), "httpConfiguration") {
			t.Errorf("unexpected Maven settings.xml:\n%s", settings)
		}
		initScript, err := os.ReadFile(env["MAZE_GRADLE_INIT_SCRIPT"])
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(initScript), "repository.authentication { basic(BasicAuthentication) }") {
			t.Errorf("HTTPS Gradle init script missing BasicAuthentication:\n%s", initScript)
		}
	}
	if _, stderr, err := httpsHarness.execute("--feed", "acme/jvm", "--purpose", "install", "--", "mvn", "verify"); err != nil {
		t.Fatalf("HTTPS exec failed: %v\nstderr: %s", err, stderr)
	}
	httpsHarness.assertWorkspaceRemoved()

	// Non-HTTPS loopback Feed must never enable pre-emptive Basic Auth.
	httpResponse := strings.Replace(mavenFeedResponse, "https://pkg.packagemaze.com/acme/jvm", "http://127.0.0.1:8787/acme/jvm", 1)
	httpHarness := newExecHarness(t, httpResponse)
	httpHarness.inspect = func(env map[string]string) {
		if strings.Contains(env["MAVEN_ARGS"], "preemptiveAuth") {
			t.Errorf("HTTP MAVEN_ARGS unexpectedly enabled preemptiveAuth: %s", env["MAVEN_ARGS"])
		}
		initScript, err := os.ReadFile(env["MAZE_GRADLE_INIT_SCRIPT"])
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(initScript), "BasicAuthentication") {
			t.Errorf("HTTP Gradle init script unexpectedly enabled BasicAuthentication:\n%s", initScript)
		}
	}
	if _, stderr, err := httpHarness.execute("--feed", "acme/jvm", "--purpose", "install", "--", "gradle", "build"); err != nil {
		t.Fatalf("HTTP loopback exec failed: %v\nstderr: %s", err, stderr)
	}
	httpHarness.assertWorkspaceRemoved()
}
