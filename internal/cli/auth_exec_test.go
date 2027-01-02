package cli

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/spf13/cobra"

	"github.com/packagemaze/maze-cli/internal/auth"
	"github.com/packagemaze/maze-cli/internal/clientconfig"
	"github.com/packagemaze/maze-cli/internal/subprocess"
)

const execToken = "maze_ci_exec_secret"

const execOneFeedResponse = `{"artifact_protocol":"npm","build_number":7,"build_url":"https://www.packagemaze.com/acme/builds/7","expires_at":"2026-11-10T10:00:00Z","feed":"acme/npm","feed_base_url":"https://pkg.packagemaze.com/acme/npm","purpose":"install","scopes":["read"],"token":"` + execToken + `","token_type":"Bearer"}`

const execSeveralFeedsResponse = `{"build_number":7,"build_url":"https://www.packagemaze.com/acme/builds/7","expires_at":"2026-11-10T10:00:00Z","feeds":[{"artifact_protocol":"npm","feed":"acme/npm","feed_base_url":"https://pkg.packagemaze.com/acme/npm"},{"artifact_protocol":"pypi","feed":"acme/pypi","feed_base_url":"https://pkg.packagemaze.com/acme/pypi"}],"purpose":"install","scopes":["read"],"token":"` + execToken + `","token_type":"Bearer"}`

// childRun is what the injected runner saw while the command ran.
type childRun struct {
	spec      subprocess.Spec
	env       map[string]string
	npmrc     string
	npmrcMode fs.FileMode
	dirMode   fs.FileMode
}

type execHarness struct {
	t          *testing.T
	root       string
	cacheDir   string
	cacheDirFn func() (string, error)
	response   string
	failures   []func(http.ResponseWriter)
	clock      *testClock
	exit       int
	signal     os.Signal
	child      *childRun
	runs       int
	stopped    bool
	exchange   string
	bodies     []string
	// feed answers GET requests for a Feed whose URL starts with feedOrigin.
	feed http.HandlerFunc
	// signals, when set, is where the command's signals come from.
	signals chan os.Signal
	// inspect sees the command's environment while the command runs.
	inspect func(env map[string]string)
	// exitCode, when set, overrides h.exit for each command invocation.
	exitCode func(attempt int, env map[string]string) int
	// onRun, when set, runs as the child with access to spec (including Stderr).
	onRun func(attempt int, spec subprocess.Spec, env map[string]string) int
	// inherited adds to the environment maze itself runs in.
	inherited []string
	// cmdStderr is the exact io.Writer configured as cobra's stderr for the run.
	cmdStderr io.Writer
}

// feedOrigin in a response stands for the test server's own origin.
const feedOrigin = "https://feed-origin.invalid"

func newExecHarness(t *testing.T, response string) *execHarness {
	return &execHarness{t: t, root: t.TempDir(), cacheDir: t.TempDir(), response: response, clock: newTestClock()}
}

func (h *execHarness) dependencies() execDependencies {
	filesystem := clientconfig.OSFilesystem()
	filesystem.MkdirTemp = func(_ string, pattern string) (string, error) { return os.MkdirTemp(h.root, pattern) }
	cacheDir := h.cacheDirFn
	if cacheDir == nil {
		cacheDir = func() (string, error) { return h.cacheDir, nil }
	}
	return execDependencies{
		Filesystem: filesystem,
		CacheDir:   cacheDir,
		Environ: func() []string {
			return append([]string{"PATH=/bin", "npm_config_registry=https://registry.npmjs.org/", "PIP_EXTRA_INDEX_URL=https://pypi.org/simple/"}, h.inherited...)
		},
		Signals: func() (<-chan os.Signal, func()) {
			signals := h.signals
			if signals == nil {
				signals = make(chan os.Signal, 1)
			}
			if h.signal != nil {
				signals <- h.signal
			}
			return signals, func() { h.stopped = true }
		},
		Run: h.run,
	}
}

func (h *execHarness) run(spec subprocess.Spec, signals <-chan os.Signal) (int, error) {
	h.runs++
	child := &childRun{spec: spec, env: map[string]string{}}
	for _, entry := range spec.Env {
		name, value, _ := strings.Cut(entry, "=")
		child.env[name] = value
	}
	if path := child.env["NPM_CONFIG_USERCONFIG"]; path != "" {
		content, err := os.ReadFile(path)
		if err != nil {
			h.t.Fatalf("the npm user config does not exist while the command runs: %v", err)
		}
		child.npmrc = string(content)
		child.npmrcMode = fileMode(h.t, path)
		child.dirMode = fileMode(h.t, filepath.Dir(path))
	}
	h.child = child
	if h.inspect != nil {
		h.inspect(child.env)
	}
	select {
	case received := <-signals:
		return 128 + int(received.(syscall.Signal)), nil
	default:
		if h.onRun != nil {
			return h.onRun(h.runs, spec, child.env), nil
		}
		if h.exitCode != nil {
			return h.exitCode(h.runs, child.env), nil
		}
		return h.exit, nil
	}
}

func fileMode(t *testing.T, path string) fs.FileMode {
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Mode().Perm()
}

func (h *execHarness) newServer() *httptest.Server {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if h.feed != nil && request.Method == http.MethodGet {
			h.feed(writer, request)
			return
		}
		content, _ := io.ReadAll(request.Body)
		h.exchange = string(content)
		h.bodies = append(h.bodies, h.exchange)
		if attempt := len(h.bodies); attempt <= len(h.failures) {
			h.failures[attempt-1](writer)
			return
		}
		_, _ = io.WriteString(writer, strings.ReplaceAll(h.response, feedOrigin, server.URL))
	}))
	return server
}

func (h *execHarness) executeAgainst(server *httptest.Server, args ...string) (string, string, error) {
	deps := auth.Dependencies{
		Env:        mapLookup(map[string]string{"MAZE_OIDC_TOKEN": "platform-identity"}),
		HTTPClient: server.Client(),
		Now:        h.clock.Now,
		Sleep:      h.clock.Sleep,
	}
	root := &cobra.Command{Use: "maze", SilenceUsage: true, SilenceErrors: true}
	authCommand := &cobra.Command{Use: "auth"}
	authCommand.AddCommand(newAuthExecCommand(deps, h.dependencies()))
	root.AddCommand(authCommand)
	var stdout, stderr bytes.Buffer
	h.cmdStderr = &stderr
	root.SetOut(&stdout)
	root.SetErr(&stderr)
	root.SetArgs(append([]string{"auth", "exec", "--api-url", server.URL, "--allow-insecure-localhost"}, args...))
	err := root.Execute()
	return stdout.String(), stderr.String(), err
}

// execute runs maze auth exec against a backend answering with each of
// h.failures, then h.response.
func (h *execHarness) execute(args ...string) (string, string, error) {
	server := h.newServer()
	defer server.Close()
	return h.executeAgainst(server, args...)
}

func (h *execHarness) assertWorkspaceRemoved() {
	h.t.Helper()
	entries, err := os.ReadDir(h.root)
	if err != nil || len(entries) != 0 {
		h.t.Fatalf("private configuration left behind: %v %v", entries, err)
	}
	if !h.stopped {
		h.t.Fatalf("signals were not released")
	}
}

func TestAuthExecRunsTheCommandWithNpmFeedConfiguration(t *testing.T) {
	h := newExecHarness(t, execOneFeedResponse)
	stdout, stderr, err := h.execute("--feed", "acme/npm", "--purpose", "install", "--", "npm", "ci", "--no-audit")
	if err != nil {
		t.Fatalf("command returned error: %v\nstderr: %s", err, stderr)
	}
	child := h.child
	if child.spec.Path != "npm" || strings.Join(child.spec.Args, " ") != "ci --no-audit" {
		t.Fatalf("argv = %s %v", child.spec.Path, child.spec.Args)
	}
	for name, want := range map[string]string{
		"MAZE_TOKEN":            execToken,
		"COREPACK_NPM_REGISTRY": "https://pkg.packagemaze.com/acme/npm",
		"COREPACK_NPM_TOKEN":    execToken,
		"PATH":                  "/bin",
	} {
		if child.env[name] != want {
			t.Fatalf("%s = %q, want %q", name, child.env[name], want)
		}
	}
	if _, inherited := child.env["npm_config_registry"]; inherited {
		t.Fatalf("an inherited registry would outrank the user config")
	}
	if child.env["PIP_EXTRA_INDEX_URL"] != "https://pypi.org/simple/" {
		t.Fatalf("PyPI variables changed without a PyPI Feed: %#v", child.env)
	}
	if child.npmrc != "registry=https://pkg.packagemaze.com/acme/npm/\nreplace-registry-host=npmjs\n//pkg.packagemaze.com/acme/npm/:_authToken=${MAZE_TOKEN}\n" {
		t.Fatalf("npmrc = %q", child.npmrc)
	}
	if runtime.GOOS != "windows" && (child.npmrcMode != 0o600 || child.dirMode != 0o700) {
		t.Fatalf("modes: file %v, dir %v", child.npmrcMode, child.dirMode)
	}
	for _, arg := range append([]string{child.spec.Path}, child.spec.Args...) {
		if strings.Contains(arg, execToken) {
			t.Fatalf("the Token reached the command line")
		}
	}
	if strings.Contains(stdout+stderr, execToken) || stdout != "" || stderr != "" {
		t.Fatalf("stdout = %q, stderr = %q", stdout, stderr)
	}
	if !strings.Contains(h.exchange, `"feed":"acme/npm"`) {
		t.Fatalf("exchange = %s", h.exchange)
	}
	h.assertWorkspaceRemoved()
}

func TestAuthExecResendsTheIdenticalExchangeBeforeRunningTheCommand(t *testing.T) {
	h := newExecHarness(t, execOneFeedResponse)
	h.failures = []func(http.ResponseWriter){dropConnection, answer(http.StatusServiceUnavailable, "3", ""), truncatedToken}
	stdout, stderr, err := h.execute("--feed", "acme/npm", "--purpose", "install", "--", "npm", "ci")
	if err != nil {
		t.Fatalf("command returned error: %v\nstderr: %s", err, stderr)
	}
	secret := assertOneRequestResent(t, h.bodies, 4)
	if !strings.Contains(h.bodies[0], `"oidc_token":"platform-identity"`) || h.child == nil || h.child.env["MAZE_TOKEN"] != execToken {
		t.Fatalf("exchange = %s, child = %+v", h.bodies[0], h.child)
	}
	wantStderr := "PackageMaze gave no readable answer; retrying the token exchange in 1s\n" +
		"PackageMaze answered HTTP 503; retrying the token exchange in 3s\n" +
		"PackageMaze gave no readable answer; retrying the token exchange in 4s\n"
	if stderr != wantStderr || stdout != "" {
		t.Fatalf("stdout = %q, stderr = %q", stdout, stderr)
	}
	for _, value := range append(append([]string{h.child.spec.Path}, h.child.spec.Args...), h.child.spec.Env...) {
		if strings.Contains(value, secret) {
			t.Fatalf("the retry secret reached the command")
		}
	}
	h.assertWorkspaceRemoved()
}

func TestAuthExecStopsAtAReplayedIdentityWithoutRunningTheCommand(t *testing.T) {
	h := newExecHarness(t, execOneFeedResponse)
	h.failures = []func(http.ResponseWriter){answer(http.StatusConflict, "", replayedRefusal)}
	_, stderr, err := h.execute("--feed", "acme/npm", "--purpose", "install", "--", "npm", "ci")
	if err == nil || !strings.Contains(err.Error(), "oidc_assertion_replayed") || len(h.bodies) != 1 || h.child != nil || stderr != "" {
		t.Fatalf("err = %v, exchanges = %d, ran = %v, stderr = %q", err, len(h.bodies), h.child != nil, stderr)
	}
}

func TestAuthExecSeveralFeedsConfiguresEachArtifactProtocol(t *testing.T) {
	h := newExecHarness(t, execSeveralFeedsResponse)
	_, stderr, err := h.execute("--feed", "acme/npm", "--feed", "acme/pypi", "--purpose", "install", "--verbose", "--", "make", "install")
	if err != nil {
		t.Fatalf("command returned error: %v", err)
	}
	if !strings.Contains(h.exchange, `"feeds":["acme/npm","acme/pypi"]`) || strings.Contains(h.exchange, `"provider"`) {
		t.Fatalf("exchange = %s", h.exchange)
	}
	index := "https://__token__:" + execToken + "@pkg.packagemaze.com/acme/pypi/simple/"
	if h.child.env["PIP_INDEX_URL"] != index || h.child.env["UV_DEFAULT_INDEX"] != index {
		t.Fatalf("env = %#v", h.child.env)
	}
	if _, inherited := h.child.env["PIP_EXTRA_INDEX_URL"]; inherited {
		t.Fatalf("an inherited extra index was kept")
	}
	if h.child.env["NPM_CONFIG_USERCONFIG"] == "" {
		t.Fatalf("npm was not configured")
	}
	for _, want := range []string{
		"PackageMaze OIDC exchange provider: none named; the supplied identity token's issuer selects it\n",
		"maze auth exec: npm Feed acme/npm at https://pkg.packagemaze.com/acme/npm\n",
		"maze auth exec: pypi Feed acme/pypi at https://pkg.packagemaze.com/acme/pypi\n",
		"maze auth exec: set MAZE_TOKEN, NPM_CONFIG_USERCONFIG,",
		"PIP_INDEX_URL, UV_DEFAULT_INDEX\n",
		"maze auth exec: cleared NPM_CONFIG_REGISTRY, UV_INDEX_URL",
	} {
		if !strings.Contains(stderr, want) {
			t.Fatalf("stderr lacks %q:\n%s", want, stderr)
		}
	}
	if strings.Contains(stderr, execToken) {
		t.Fatalf("verbose output holds the Token")
	}
	h.assertWorkspaceRemoved()
}

func TestAuthExecReturnsTheCommandsExitStatusAndCleansUp(t *testing.T) {
	h := newExecHarness(t, execOneFeedResponse)
	h.exit = 3
	_, _, err := h.execute("--feed", "acme/npm", "--purpose", "install", "--", "npm", "test")
	var exit *ExitError
	if !errors.As(err, &exit) || exit.Code != 3 {
		t.Fatalf("err = %v, want exit status 3", err)
	}
	h.assertWorkspaceRemoved()
}

func TestAuthExecCleansUpAfterASignal(t *testing.T) {
	h := newExecHarness(t, execOneFeedResponse)
	h.signal = syscall.SIGTERM
	_, _, err := h.execute("--feed", "acme/npm", "--purpose", "install", "--", "npm", "ci")
	var exit *ExitError
	if !errors.As(err, &exit) || exit.Code != 128+int(syscall.SIGTERM) {
		t.Fatalf("err = %v, want the signal's exit status", err)
	}
	h.assertWorkspaceRemoved()
}

func TestAuthExecRefusesWhatItCannotConfigureBeforeRunningAnything(t *testing.T) {
	h := newExecHarness(t, strings.Replace(execOneFeedResponse, `"artifact_protocol":"npm"`, `"artifact_protocol":"cargo"`, 1))
	_, _, err := h.execute("--feed", "acme/npm", "--purpose", "install", "--", "cargo", "build")
	if err == nil || !strings.Contains(err.Error(), `Artifact Protocol "cargo"`) || h.child != nil {
		t.Fatalf("err = %v, ran = %v", err, h.child != nil)
	}
	h.assertWorkspaceRemoved()
}

func TestAuthExecRefusesOutputFlagsAndAMissingCommand(t *testing.T) {
	for _, test := range []struct {
		args []string
		want string
	}{
		{args: []string{"--format", "shell", "--", "npm", "ci"}, want: "--format does not apply to maze auth exec"},
		{args: []string{"--json", "--", "npm", "ci"}, want: "--json does not apply to maze auth exec"},
		{args: []string{"--"}, want: "maze auth exec needs a command to run after --"},
		{args: []string{"--identity-token-stdin", "--oidc-token-stdin", "--", "npm", "ci"}, want: "--oidc-token-stdin is the earlier name of --identity-token-stdin; pass only one of them"},
	} {
		h := newExecHarness(t, execOneFeedResponse)
		_, _, err := h.execute(append([]string{"--feed", "acme/npm", "--purpose", "install"}, test.args...)...)
		if err == nil || !strings.Contains(err.Error(), test.want) || h.exchange != "" {
			t.Fatalf("args %v: err = %v, exchanged = %v", test.args, err, h.exchange != "")
		}
	}
}

func TestAuthExecStopsParsingFlagsAtTheCommand(t *testing.T) {
	h := newExecHarness(t, execOneFeedResponse)
	_, _, err := h.execute("--feed", "acme/npm", "--purpose", "install", "npm", "ci", "--verbose", "--feed", "x")
	if err != nil {
		t.Fatalf("command returned error: %v", err)
	}
	if strings.Join(h.child.spec.Args, " ") != "ci --verbose --feed x" {
		t.Fatalf("args = %v", h.child.spec.Args)
	}
}

func TestAuthExecStripsIdentityTokenEnvVarsFromChild(t *testing.T) {
	h := newExecHarness(t, execOneFeedResponse)
	deps := h.dependencies()
	deps.Environ = func() []string {
		return []string{
			"PATH=/bin",
			"MAZE_OIDC_TOKEN=oidc-secret-1",
			"MAZE_IDENTITY_TOKEN=oidc-secret-2",
			"PACKAGEMAZE_OIDC_TOKEN=oidc-secret-3",
			"CUSTOM_ID_TOKEN=oidc-secret-4",
		}
	}
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		content, _ := io.ReadAll(request.Body)
		h.exchange = string(content)
		_, _ = io.WriteString(writer, h.response)
	}))
	defer server.Close()
	authDeps := auth.Dependencies{
		Env:        mapLookup(map[string]string{"CUSTOM_ID_TOKEN": "oidc-secret-4"}),
		HTTPClient: server.Client(),
		Now:        h.clock.Now,
		Sleep:      h.clock.Sleep,
	}
	root := &cobra.Command{Use: "maze", SilenceUsage: true, SilenceErrors: true}
	authCommand := &cobra.Command{Use: "auth"}
	authCommand.AddCommand(newAuthExecCommand(authDeps, deps))
	root.AddCommand(authCommand)
	var stdout, stderr bytes.Buffer
	root.SetOut(&stdout)
	root.SetErr(&stderr)
	root.SetArgs([]string{
		"auth", "exec",
		"--api-url", server.URL,
		"--allow-insecure-localhost",
		"--identity-token-env", "CUSTOM_ID_TOKEN",
		"--feed", "acme/npm",
		"--purpose", "install",
		"--", "npm", "ci",
	})
	if err := root.Execute(); err != nil {
		t.Fatalf("command returned error: %v\nstderr: %s", err, stderr.String())
	}
	for _, secretVar := range []string{"MAZE_OIDC_TOKEN", "MAZE_IDENTITY_TOKEN", "PACKAGEMAZE_OIDC_TOKEN", "CUSTOM_ID_TOKEN"} {
		if _, leaked := h.child.env[secretVar]; leaked {
			t.Fatalf("child inherited identity token env var %s", secretVar)
		}
	}
	h.assertWorkspaceRemoved()
}
