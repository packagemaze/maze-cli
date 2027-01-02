package cli

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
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
	"time"

	"github.com/packagemaze/maze-cli/internal/auth"
	"github.com/packagemaze/maze-cli/internal/subprocess"
)

const hexFeedResponse = `{"artifact_protocol":"hex","build_number":7,"build_url":"https://www.packagemaze.com/acme/builds/7","expires_at":"2026-11-10T10:00:00Z","feed":"acme/hex","feed_base_url":"` + feedOrigin + `/acme/hex","purpose":"install","scopes":["read"],"token":"` + execToken + `","token_type":"Bearer"}`

func hexFeedKey(t *testing.T) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

// serveHexKey answers as a Hex Feed that knows only its public key.
func serveHexKey(key string) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/acme/hex/public_key" || request.Header.Get("Authorization") != "Bearer "+execToken {
			writer.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(writer, key)
	}
}

func TestAuthExecConfiguresAHexFeedAndCleansUp(t *testing.T) {
	h := newExecHarness(t, hexFeedResponse)
	key := hexFeedKey(t)
	h.feed = serveHexKey(key)
	h.exit = 4
	h.inspect = func(env map[string]string) {
		for _, path := range []string{
			filepath.Join(env["HEX_HOME"], "hex.config"),
			filepath.Join(env["REBAR_GLOBAL_CONFIG_DIR"], ".config", "rebar3", "hex.config"),
		} {
			content, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("a client's configuration does not exist while the command runs: %v", err)
			}
			if !strings.Contains(string(content), strings.ReplaceAll(key, "\n", `\n`)) || strings.Contains(string(content), execToken) {
				t.Errorf("%s = %s", path, content)
			}
			if runtime.GOOS != "windows" && (fileMode(t, path) != 0o600 || fileMode(t, filepath.Dir(path)) != 0o700) {
				t.Errorf("%s: file %v, dir %v", path, fileMode(t, path), fileMode(t, filepath.Dir(path)))
			}
		}
	}
	stdout, stderr, err := h.execute("--feed", "acme/hex", "--purpose", "install", "--verbose", "--", "mix", "deps.get")
	if exit, ok := err.(*ExitError); !ok || exit.Code != 4 {
		t.Fatalf("err = %v, want the command's status 4\nstderr: %s", err, stderr)
	}
	env := h.child.env
	if !strings.HasSuffix(env["HEX_TRUSTED_MIRROR_URL"], "/acme/hex") || env["HEX_API_URL"] != env["HEX_TRUSTED_MIRROR_URL"]+"/api" ||
		env["HEX_REPOS_KEY"] != execToken || env["HEX_API_KEY"] != execToken {
		t.Errorf("env = %v", env)
	}
	if stdout != "" || strings.Contains(stderr, execToken) || !strings.Contains(stderr, "HEX_REPOS_KEY") {
		t.Errorf("stdout = %q, stderr = %q", stdout, stderr)
	}
	h.assertWorkspaceRemoved()
}

func TestAuthExecRunsNothingWithoutTheHexFeedsPublicKey(t *testing.T) {
	for _, purpose := range []string{"install", "docker-build", "test"} {
		h := newExecHarness(t, hexFeedResponse)
		h.feed = func(writer http.ResponseWriter, _ *http.Request) { writer.WriteHeader(http.StatusUnauthorized) }
		_, _, err := h.execute("--feed", "acme/hex", "--purpose", purpose, "--", "mix", "deps.get")
		if err == nil || !strings.Contains(err.Error(), "fetch the public key of Feed acme/hex") || strings.Contains(err.Error(), execToken) || h.child != nil {
			t.Fatalf("%s: err = %v, ran = %v", purpose, err, h.child != nil)
		}
		h.assertWorkspaceRemoved()
	}
}

// A publish Token may not read the Feed, its public key included.
func TestAuthExecPublishesToAHexFeedWithoutItsPublicKey(t *testing.T) {
	h := newExecHarness(t, hexFeedResponse)
	h.inherited = []string{"HEX_UNSAFE_HTTPS=1"}
	h.feed = func(writer http.ResponseWriter, request *http.Request) {
		t.Errorf("a publish Token was used to read %s", request.URL.Path)
		writer.WriteHeader(http.StatusUnauthorized)
	}
	h.inspect = func(env map[string]string) {
		for path, want := range map[string]string{
			filepath.Join(env["HEX_HOME"], "hex.config"):                                     "oauth_exchange => false",
			filepath.Join(env["REBAR_GLOBAL_CONFIG_DIR"], ".config", "rebar3", "hex.config"): "repo_verify => true",
		} {
			content, err := os.ReadFile(path)
			if err != nil || !strings.Contains(string(content), want) || strings.Contains(string(content), "public_key") {
				t.Errorf("%s = %s, err = %v", path, content, err)
			}
		}
	}
	_, stderr, err := h.execute("--feed", "acme/hex", "--purpose", "publish", "--", "mix", "hex.publish", "--yes")
	if err != nil {
		t.Fatalf("err = %v\nstderr: %s", err, stderr)
	}
	if env := h.child.env; env["HEX_API_KEY"] != execToken || env["HEX_UNSAFE_REGISTRY"] != "0" || env["HEX_NO_VERIFY_REPO_ORIGIN"] != "0" || env["HEX_UNSAFE_HTTPS"] != "0" {
		t.Errorf("env = %v", env)
	}
	h.assertWorkspaceRemoved()
}

func TestAuthExecStopsOnASignalWhileItFetchesTheHexFeedsPublicKey(t *testing.T) {
	h := newExecHarness(t, hexFeedResponse)
	h.signals = make(chan os.Signal, 1)
	h.feed = func(_ http.ResponseWriter, request *http.Request) {
		h.signals <- syscall.SIGTERM
		<-request.Context().Done()
	}
	_, _, err := h.execute("--feed", "acme/hex", "--purpose", "install", "--", "mix", "deps.get")
	if err == nil || !strings.Contains(err.Error(), "stopped by a signal") || h.child != nil {
		t.Fatalf("err = %v, ran = %v", err, h.child != nil)
	}
	h.assertWorkspaceRemoved()
}

func TestAuthDockerBundleCreatesHexBundleAndNeverPrintsToken(t *testing.T) {
	key := hexFeedKey(t)
	feed := serveHexKey(key)
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method == http.MethodGet {
			feed(writer, request)
			return
		}
		_, _ = io.WriteString(writer, strings.ReplaceAll(hexFeedResponse, feedOrigin, server.URL))
	}))
	defer server.Close()
	run := func(dir string) (string, error) {
		var stdout, stderr bytes.Buffer
		root := NewRootCommand(auth.Dependencies{
			HTTPClient: server.Client(),
			Env:        mapLookup(map[string]string{"MAZE_OIDC_TOKEN": "platform-identity"}),
		})
		root.SetOut(&stdout)
		root.SetErr(&stderr)
		root.SetArgs([]string{"auth", "docker-bundle", "--api-url", server.URL + "/v1", "--allow-insecure-localhost", "--feed", "acme/hex", "--secret-id", "packagemaze_hex_app", "--output-dir", dir, "--verbose"})
		err := root.Execute()
		if strings.Contains(stdout.String()+stderr.String(), execToken) {
			t.Errorf("the Token was printed: stdout = %s, stderr = %s", stdout.String(), stderr.String())
		}
		return stdout.String(), err
	}

	stdout, err := run(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var bundle struct {
		SecretID   string `json:"secret_id"`
		SecretPath string `json:"secret_path"`
	}
	if err := json.Unmarshal([]byte(stdout), &bundle); err != nil {
		t.Fatal(err)
	}
	script, err := os.ReadFile(bundle.SecretPath)
	if err != nil {
		t.Fatal(err)
	}
	if bundle.SecretID != "packagemaze_hex_app" || !strings.Contains(string(script), "HEX_REPOS_KEY='"+execToken+"'") ||
		!strings.Contains(string(script), strings.ReplaceAll(key, "\n", `\n`)) {
		t.Errorf("bundle = %+v, script:\n%s", bundle, script)
	}
	if runtime.GOOS != "windows" && fileMode(t, bundle.SecretPath) != 0o600 {
		t.Errorf("bundle mode = %v", fileMode(t, bundle.SecretPath))
	}

	feed = func(writer http.ResponseWriter, _ *http.Request) { writer.WriteHeader(http.StatusForbidden) }
	dir := t.TempDir()
	if _, err := run(dir); err == nil || !strings.Contains(err.Error(), "HTTP 403") {
		t.Errorf("without the public key: err = %v", err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Errorf("a failed bundle left %v, err = %v", entries, err)
	}
}

// An older Rebar3, such as the 3.27.0 in the official erlang images, reads only
// HEX_CDN and its own file. Without these two it would use Hex.pm in place of
// the Feed, and with a publish Token there is no Feed key to stop it.
func TestAuthExecKeepsAnOlderRebar3OnTheFeedForEveryPurpose(t *testing.T) {
	key := hexFeedKey(t)
	for _, purpose := range []string{"install", "docker-build", "test", "publish"} {
		h := newExecHarness(t, hexFeedResponse)
		h.feed = serveHexKey(key)
		h.inherited = []string{"HEX_CDN=https://cdn.example", "HEX_MIRROR=https://mirror.example"}
		h.inspect = func(env map[string]string) {
			if feed := env["HEX_TRUSTED_MIRROR_URL"]; !strings.HasSuffix(feed, "/acme/hex") || env["HEX_CDN"] != feed {
				t.Errorf("%s: HEX_CDN = %q, HEX_TRUSTED_MIRROR_URL = %q", purpose, env["HEX_CDN"], feed)
			}
			content, err := os.ReadFile(filepath.Join(env["REBAR_GLOBAL_CONFIG_DIR"], ".config", "rebar3", "hex.config"))
			if err != nil || !strings.Contains(string(content), `api_url => <<"`+env["HEX_API_URL"]+`">>`) {
				t.Errorf("%s: Rebar3 file = %s, err = %v", purpose, content, err)
			}
		}
		if _, stderr, err := h.execute("--feed", "acme/hex", "--purpose", purpose, "--", "rebar3", "compile"); err != nil {
			t.Fatalf("%s: err = %v\nstderr: %s", purpose, err, stderr)
		}
	}
}

func TestAuthExecPersistsPerFeedHexAndRebar3CacheAndCachesPublicKeyFor24Hours(t *testing.T) {
	h := newExecHarness(t, hexFeedResponse)
	key := hexFeedKey(t)
	var keyFetches int
	h.feed = func(writer http.ResponseWriter, request *http.Request) {
		keyFetches++
		serveHexKey(key)(writer, request)
	}
	server := h.newServer()
	defer server.Close()

	var firstHexHome, firstRebarCache, firstRebarConfig string
	h.inspect = func(env map[string]string) {
		firstHexHome = env["HEX_HOME"]
		firstRebarCache = env["REBAR_CACHE_DIR"]
		firstRebarConfig = env["REBAR_GLOBAL_CONFIG_DIR"]
		// Simulate Hex and Rebar3 writing cached packages under their persistent cache dirs.
		if err := os.WriteFile(filepath.Join(firstHexHome, "cached-tarball.tar"), []byte("hex-pkg"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(firstRebarCache, "cached-rebar.tar"), []byte("rebar-pkg"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, stderr, err := h.executeAgainst(server, "--feed", "acme/hex", "--purpose", "install", "--", "mix", "deps.get"); err != nil {
		t.Fatalf("run 1: err = %v\nstderr: %s", err, stderr)
	}
	if keyFetches != 1 {
		t.Fatalf("run 1 key fetches = %d, want 1", keyFetches)
	}
	if !strings.HasPrefix(firstHexHome, filepath.Join(h.cacheDir, "packagemaze", "hex")) ||
		!strings.HasPrefix(firstRebarCache, filepath.Join(h.cacheDir, "packagemaze", "hex")) {
		t.Fatalf("cache dirs not under UserCacheDir: HEX_HOME=%q REBAR_CACHE_DIR=%q", firstHexHome, firstRebarCache)
	}
	if !strings.HasPrefix(firstRebarConfig, h.root) {
		t.Fatalf("REBAR_GLOBAL_CONFIG_DIR = %q, want ephemeral workspace under %q", firstRebarConfig, h.root)
	}
	h.assertWorkspaceRemoved()

	// Run 2 within 24h: zero /public_key fetches, reuses exact same persistent caches, new ephemeral Rebar3 config.
	h.clock.now = h.clock.now.Add(23 * time.Hour)
	h.inspect = func(env map[string]string) {
		if env["HEX_HOME"] != firstHexHome || env["REBAR_CACHE_DIR"] != firstRebarCache {
			t.Errorf("run 2 cache dirs changed: HEX_HOME=%q REBAR_CACHE_DIR=%q", env["HEX_HOME"], env["REBAR_CACHE_DIR"])
		}
		if env["REBAR_GLOBAL_CONFIG_DIR"] == firstRebarConfig || !strings.HasPrefix(env["REBAR_GLOBAL_CONFIG_DIR"], h.root) {
			t.Errorf("run 2 REBAR_GLOBAL_CONFIG_DIR = %q", env["REBAR_GLOBAL_CONFIG_DIR"])
		}
		if _, err := os.Stat(filepath.Join(env["HEX_HOME"], "cached-tarball.tar")); err != nil {
			t.Errorf("Hex cached tarball did not persist: %v", err)
		}
		if _, err := os.Stat(filepath.Join(env["REBAR_CACHE_DIR"], "cached-rebar.tar")); err != nil {
			t.Errorf("Rebar3 cached tarball did not persist: %v", err)
		}
	}
	if _, stderr, err := h.executeAgainst(server, "--feed", "acme/hex", "--purpose", "install", "--", "mix", "deps.get"); err != nil {
		t.Fatalf("run 2: err = %v\nstderr: %s", err, stderr)
	}
	if keyFetches != 1 {
		t.Fatalf("run 2 key fetches = %d, want 1 (cache hit)", keyFetches)
	}
	h.assertWorkspaceRemoved()

	// Run 3 after 24h TTL expiry re-fetches /public_key.
	h.clock.now = h.clock.now.Add(time.Hour)
	h.inspect = nil
	if _, stderr, err := h.executeAgainst(server, "--feed", "acme/hex", "--purpose", "install", "--", "mix", "deps.get"); err != nil {
		t.Fatalf("run 3: err = %v\nstderr: %s", err, stderr)
	}
	if keyFetches != 2 {
		t.Fatalf("run 3 key fetches = %d, want 2 (TTL expired)", keyFetches)
	}
	h.assertWorkspaceRemoved()

	// Verify zero occurrences of the Token anywhere under the persistent cache directory.
	err := filepath.WalkDir(h.cacheDir, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil || entry.IsDir() {
			return walkErr
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if strings.Contains(string(data), execToken) {
			t.Errorf("canary Token persisted in %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestAuthExecRefreshesStaleCachedHexPublicKeyWithoutRerunningCommand(t *testing.T) {
	h := newExecHarness(t, hexFeedResponse)
	keyA := hexFeedKey(t)
	keyB := hexFeedKey(t)
	currentKey := keyA
	var keyFetches int
	h.feed = func(writer http.ResponseWriter, request *http.Request) {
		keyFetches++
		serveHexKey(currentKey)(writer, request)
	}
	server := h.newServer()
	defer server.Close()

	// Run 1 caches keyA and seeds stale Hex/Rebar3 registry index files.
	var hexHome, rebarCache string
	h.inspect = func(env map[string]string) {
		hexHome = env["HEX_HOME"]
		rebarCache = env["REBAR_CACHE_DIR"]
		for _, path := range []string{
			filepath.Join(hexHome, "cache.bin"),
			filepath.Join(hexHome, "cache.ets"),
			filepath.Join(rebarCache, "hex", "packages.idx"),
			filepath.Join(rebarCache, "hex", "hexpm", "packages.idx"),
		} {
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte("old-feed-index"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, stderr, err := h.executeAgainst(server, "--feed", "acme/hex", "--purpose", "install", "--", "mix", "deps.get"); err != nil {
		t.Fatalf("run 1: err = %v\nstderr: %s", err, stderr)
	}
	if keyFetches != 1 {
		t.Fatalf("run 1 key fetches = %d, want 1", keyFetches)
	}

	// Simulate Feed deletion & recreation with keyB within the 24h cache window.
	currentKey = keyB
	h.clock.now = h.clock.now.Add(time.Hour)
	h.runs = 0
	h.inspect = nil
	h.onRun = func(attempt int, spec subprocess.Spec, env map[string]string) int {
		if spec.Stderr != h.cmdStderr {
			t.Errorf("attempt %d: stderr was wrapped instead of passed through directly", attempt)
		}
		// Simulate signature verification failure with stale cached keyA.
		return 1
	}
	_, stderr, err := h.executeAgainst(server, "--feed", "acme/hex", "--purpose", "install", "--", "mix", "deps.get")
	var exitErr *ExitError
	if !errors.As(err, &exitErr) || exitErr.Code != 1 {
		t.Fatalf("err = %v, want ExitError(1)\nstderr: %s", err, stderr)
	}
	// Command must NEVER be executed a second time automatically.
	if h.runs != 1 || keyFetches != 2 {
		t.Fatalf("runs = %d (want 1, never re-run), keyFetches = %d (want 2)", h.runs, keyFetches)
	}
	if !strings.Contains(stderr, "public key for Feed acme/hex changed; refreshed cached key and Hex registry index — re-run the command") || strings.Contains(stderr, execToken) {
		t.Errorf("stderr = %q", stderr)
	}
	// Stale registry indexes must be cleared, and public_key.pem + hex.config refreshed to keyB.
	for _, path := range []string{
		filepath.Join(hexHome, "cache.bin"),
		filepath.Join(hexHome, "cache.ets"),
		filepath.Join(rebarCache, "hex", "packages.idx"),
		filepath.Join(rebarCache, "hex", "hexpm", "packages.idx"),
	} {
		if _, statErr := os.Stat(path); !errors.Is(statErr, os.ErrNotExist) {
			t.Errorf("stale registry index %s still present after refresh: %v", path, statErr)
		}
	}
	escapedB := strings.ReplaceAll(keyB, "\n", `\n`)
	if cfg, readErr := os.ReadFile(filepath.Join(hexHome, "hex.config")); readErr != nil || !strings.Contains(string(cfg), escapedB) {
		t.Errorf("persistent hex.config not refreshed to keyB: err=%v cfg=%s", readErr, cfg)
	}
	h.assertWorkspaceRemoved()

	// Manual re-run uses the refreshed cached keyB with zero extra /public_key fetches and succeeds.
	h.runs = 0
	h.onRun = func(_ int, _ subprocess.Spec, env map[string]string) int {
		hexCfg, readErr := os.ReadFile(filepath.Join(env["HEX_HOME"], "hex.config"))
		if readErr != nil || !strings.Contains(string(hexCfg), escapedB) {
			t.Errorf("re-run hex.config missing keyB: err=%v cfg=%s", readErr, hexCfg)
		}
		rebarCfg, readErr := os.ReadFile(filepath.Join(env["REBAR_GLOBAL_CONFIG_DIR"], ".config", "rebar3", "hex.config"))
		if readErr != nil || !strings.Contains(string(rebarCfg), escapedB) {
			t.Errorf("re-run rebar hex.config missing keyB: err=%v cfg=%s", readErr, rebarCfg)
		}
		return 0
	}
	if _, stderr, err := h.executeAgainst(server, "--feed", "acme/hex", "--purpose", "install", "--", "mix", "deps.get"); err != nil {
		t.Fatalf("manual re-run failed: err = %v\nstderr: %s", err, stderr)
	}
	if h.runs != 1 || keyFetches != 2 {
		t.Fatalf("manual re-run runs = %d (want 1), keyFetches = %d (want 2)", h.runs, keyFetches)
	}
	h.assertWorkspaceRemoved()
}

func TestAuthExecDoesNotRefetchOrSniffStderrWhenCachedHexRunExitsZero(t *testing.T) {
	h := newExecHarness(t, hexFeedResponse)
	keyA := hexFeedKey(t)
	keyB := hexFeedKey(t)
	currentKey := keyA
	var keyFetches int
	h.feed = func(writer http.ResponseWriter, request *http.Request) {
		keyFetches++
		serveHexKey(currentKey)(writer, request)
	}
	server := h.newServer()
	defer server.Close()

	// Warm cache with keyA.
	if _, stderr, err := h.executeAgainst(server, "--feed", "acme/hex", "--purpose", "install", "--", "mix", "deps.get"); err != nil {
		t.Fatalf("warm run: err = %v\nstderr: %s", err, stderr)
	}

	// Rotate Feed to keyB; command writes signature error to stderr but exits 0.
	// maze must pass stderr directly through without sniffing or re-running.
	currentKey = keyB
	h.runs = 0
	h.onRun = func(_ int, spec subprocess.Spec, _ map[string]string) int {
		if spec.Stderr != h.cmdStderr {
			t.Errorf("stderr was wrapped instead of passed directly through")
		}
		_, _ = io.WriteString(spec.Stderr, "signature verification failed\n")
		return 0
	}
	_, stderr, err := h.executeAgainst(server, "--feed", "acme/hex", "--purpose", "install", "--", "mix", "deps.get")
	if err != nil {
		t.Fatalf("err = %v\nstderr: %s", err, stderr)
	}
	if h.runs != 1 || keyFetches != 1 {
		t.Fatalf("runs=%d (want 1) keyFetches=%d (want 1, no refetch on exit 0)", h.runs, keyFetches)
	}
	h.assertWorkspaceRemoved()
}

func TestAuthExecDoesNotPrintRefreshNoticeWhenPublicKeyIsUnchanged(t *testing.T) {
	h := newExecHarness(t, hexFeedResponse)
	key := hexFeedKey(t)
	var keyFetches int
	h.feed = func(writer http.ResponseWriter, request *http.Request) {
		keyFetches++
		serveHexKey(key)(writer, request)
	}
	server := h.newServer()
	defer server.Close()

	// Warm cache.
	if _, stderr, err := h.executeAgainst(server, "--feed", "acme/hex", "--purpose", "install", "--", "mix", "deps.get"); err != nil {
		t.Fatalf("warm run: err = %v\nstderr: %s", err, stderr)
	}
	// Cached run fails for an unrelated reason (exit 4) while server key is unchanged.
	h.runs = 0
	h.exit = 4
	_, stderr, err := h.executeAgainst(server, "--feed", "acme/hex", "--purpose", "install", "--", "mix", "deps.get")
	var exitErr *ExitError
	if !errors.As(err, &exitErr) || exitErr.Code != 4 {
		t.Fatalf("err = %v, want ExitError(4)\nstderr: %s", err, stderr)
	}
	if h.runs != 1 || keyFetches != 2 || stderr != "" {
		t.Fatalf("runs = %d (want 1), keyFetches = %d (want 2), stderr = %q", h.runs, keyFetches, stderr)
	}
	h.assertWorkspaceRemoved()
}

func TestAuthExecScrubsCanarySecretWrittenToHexConfigOnExitAndSkipsUnchangedRewrite(t *testing.T) {
	const canarySecret = "canary_hex_user_oauth_secret_9a8b7c"
	for _, exitCode := range []int{0, 2} {
		h := newExecHarness(t, hexFeedResponse)
		key := hexFeedKey(t)
		h.feed = serveHexKey(key)
		server := h.newServer()
		defer server.Close()

		var hexConfigPath string
		h.onRun = func(_ int, _ subprocess.Spec, env map[string]string) int {
			hexConfigPath = filepath.Join(env["HEX_HOME"], "hex.config")
			existing, err := os.ReadFile(hexConfigPath)
			if err != nil {
				t.Fatalf("read hex.config: %v", err)
			}
			// Simulate a command like `mix hex.user auth` writing a secret into $HEX_HOME/hex.config.
			dirty := string(existing) + "{'$oauth_token',#{access_token => <<\"" + canarySecret + "\">>}}.\n"
			if err := os.WriteFile(hexConfigPath, []byte(dirty), 0o600); err != nil {
				t.Fatalf("write dirty hex.config: %v", err)
			}
			return exitCode
		}
		_, _, err := h.executeAgainst(server, "--feed", "acme/hex", "--purpose", "install", "--", "mix", "hex.user", "auth")
		if exitCode == 0 && err != nil {
			t.Fatalf("exit 0 run failed: %v", err)
		}
		if exitCode != 0 {
			var exitErr *ExitError
			if !errors.As(err, &exitErr) || exitErr.Code != exitCode {
				t.Fatalf("exit %d run err = %v", exitCode, err)
			}
		}
		// Walk entire persistent cache directory: 0 occurrences of canarySecret or execToken.
		err = filepath.WalkDir(h.cacheDir, func(path string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil || entry.IsDir() {
				return walkErr
			}
			data, readErr := os.ReadFile(path)
			if readErr != nil {
				return readErr
			}
			if strings.Contains(string(data), canarySecret) {
				t.Errorf("canary secret persisted in %s", path)
			}
			if strings.Contains(string(data), execToken) {
				t.Errorf("Token persisted in %s", path)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" && fileMode(t, hexConfigPath) != 0o600 {
			t.Errorf("restored hex.config mode = %v, want 0600", fileMode(t, hexConfigPath))
		}

		// Run again without touching hex.config (backdate mtime during run): exit cleanup must not rewrite it.
		backdated := time.Now().Add(-10 * time.Minute).Truncate(time.Second)
		h.onRun = func(_ int, _ subprocess.Spec, env map[string]string) int {
			if err := os.Chtimes(filepath.Join(env["HEX_HOME"], "hex.config"), backdated, backdated); err != nil {
				t.Fatalf("chtimes: %v", err)
			}
			return 0
		}
		if _, stderr, err := h.executeAgainst(server, "--feed", "acme/hex", "--purpose", "install", "--", "mix", "deps.get"); err != nil {
			t.Fatalf("clean run failed: %v\nstderr: %s", err, stderr)
		}
		info, err := os.Stat(hexConfigPath)
		if err != nil {
			t.Fatal(err)
		}
		if !info.ModTime().Equal(backdated) {
			t.Errorf("unchanged hex.config was rewritten on exit: modTime=%v, want %v", info.ModTime(), backdated)
		}
	}
}

func TestAuthExecHexFallsBackToEphemeralDirsWhenCacheDirFails(t *testing.T) {
	h := newExecHarness(t, hexFeedResponse)
	h.cacheDirFn = func() (string, error) { return "", errors.New("no cache dir") }
	h.feed = serveHexKey(hexFeedKey(t))
	h.inspect = func(env map[string]string) {
		for _, name := range []string{"HEX_HOME", "REBAR_GLOBAL_CONFIG_DIR", "REBAR_CACHE_DIR"} {
			if !strings.HasPrefix(env[name], h.root) {
				t.Errorf("%s = %q, want fallback under ephemeral %q", name, env[name], h.root)
			}
		}
	}
	if _, stderr, err := h.execute("--feed", "acme/hex", "--purpose", "install", "--", "mix", "deps.get"); err != nil {
		t.Fatalf("err = %v\nstderr: %s", err, stderr)
	}
	h.assertWorkspaceRemoved()
}
