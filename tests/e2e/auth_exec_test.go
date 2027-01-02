package e2e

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
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

const (
	execChildModeEnv   = "MAZE_E2E_EXEC_CHILD"
	execChildReportEnv = "MAZE_E2E_EXEC_REPORT"
	execChildExitEnv   = "MAZE_E2E_EXEC_EXIT"
	execChildCanaryEnv = "MAZE_E2E_HEX_CONFIG_CANARY"
	execToken          = "maze_ci_e2e_exec_secret"
)

// TestMain lets this test binary be the command maze auth exec runs.
func TestMain(m *testing.M) {
	if mode := os.Getenv(execChildModeEnv); mode != "" {
		os.Exit(runExecChild(mode))
	}
	os.Exit(m.Run())
}

type execChildReport struct {
	Env       map[string]string `json:"env"`
	Npmrc     string            `json:"npmrc"`
	NpmrcMode uint32            `json:"npmrc_mode"`
	DirMode   uint32            `json:"dir_mode"`
}

func runExecChild(mode string) int {
	report := execChildReport{Env: map[string]string{}}
	for _, name := range []string{
		"MAZE_TOKEN", "NPM_CONFIG_USERCONFIG", "YARN_NPM_AUTH_TOKEN", "COREPACK_NPM_REGISTRY",
		"PIP_INDEX_URL", "UV_DEFAULT_INDEX", "PIP_EXTRA_INDEX_URL",
		"HEX_HOME", "REBAR_GLOBAL_CONFIG_DIR", "REBAR_CACHE_DIR", "HEX_REPOS_KEY",
	} {
		if value, ok := os.LookupEnv(name); ok {
			report.Env[name] = value
		}
	}
	if path := os.Getenv("NPM_CONFIG_USERCONFIG"); path != "" {
		content, _ := os.ReadFile(path)
		report.Npmrc = string(content)
		if info, err := os.Stat(path); err == nil {
			report.NpmrcMode = uint32(info.Mode().Perm())
		}
		if info, err := os.Stat(filepath.Dir(path)); err == nil {
			report.DirMode = uint32(info.Mode().Perm())
		}
	}
	if mode == "dirty-hex-config" {
		if hexHome := os.Getenv("HEX_HOME"); hexHome != "" {
			cfgPath := filepath.Join(hexHome, "hex.config")
			existing, err := os.ReadFile(cfgPath)
			if err != nil {
				return 98
			}
			dirty := string(existing) + "{'$oauth_token',#{access_token => <<\"" + os.Getenv(execChildCanaryEnv) + "\">>}}.\n"
			if err := os.WriteFile(cfgPath, []byte(dirty), 0o600); err != nil {
				return 97
			}
		}
	}
	content, _ := json.Marshal(report)
	path := os.Getenv(execChildReportEnv)
	if os.WriteFile(path+".partial", content, 0o600) != nil || os.Rename(path+".partial", path) != nil {
		return 99
	}
	if mode == "wait" {
		time.Sleep(time.Minute)
	}
	code, _ := strconv.Atoi(os.Getenv(execChildExitEnv))
	return code
}

func buildMazeBinary(t *testing.T) string {
	t.Helper()
	binary := filepath.Join(t.TempDir(), "maze")
	if runtime.GOOS == "windows" {
		binary += ".exe"
	}
	build := exec.Command("go", "-C", packageMazeCLIDir(t), "build", "-o", binary, "./cmd/maze")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build maze: %v\n%s", err, output)
	}
	return binary
}

func execBackend(t *testing.T) *httptest.Server {
	t.Helper()
	response := `{"build_number":7,"build_url":"https://www.packagemaze.com/acme/builds/7","expires_at":"2026-11-10T10:00:00Z","feeds":[{"artifact_protocol":"npm","feed":"acme/npm","feed_base_url":"https://pkg.packagemaze.com/acme/npm"},{"artifact_protocol":"pypi","feed":"acme/pypi","feed_base_url":"https://pkg.packagemaze.com/acme/pypi"}],"purpose":"install","scopes":["read"],"token":"` + execToken + `","token_type":"Bearer"}`
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		_, _ = io.Copy(io.Discard, request.Body)
		writer.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(writer, response)
	}))
	t.Cleanup(server.Close)
	return server
}

// execCommand runs the built maze with this test binary as the command, in an
// environment that names no built-in platform and no PackageMaze settings.
func execCommand(t *testing.T, binary string, server *httptest.Server, mode string, report string, exit int) *exec.Cmd {
	t.Helper()
	command := exec.Command(binary, "auth", "exec",
		"--api-url", server.URL+"/v1", "--allow-insecure-localhost", "--provider", "oidc",
		"--feed", "acme/npm", "--feed", "acme/pypi", "--purpose", "install",
		"--", os.Args[0], "-test.run=^$")
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		if name != "GITHUB_ACTIONS" && name != "CIRCLECI" && !strings.HasPrefix(name, "MAZE_") && !strings.HasPrefix(strings.ToUpper(name), "NPM_CONFIG_") {
			command.Env = append(command.Env, entry)
		}
	}
	command.Env = append(command.Env,
		"MAZE_OIDC_TOKEN=platform-identity-token",
		"PIP_EXTRA_INDEX_URL=https://pypi.org/simple/",
		execChildModeEnv+"="+mode,
		execChildReportEnv+"="+report,
		execChildExitEnv+"="+strconv.Itoa(exit),
	)
	return command
}

func readExecChildReport(t *testing.T, path string) execChildReport {
	t.Helper()
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("the command wrote no report: %v", err)
	}
	var report execChildReport
	if err := json.Unmarshal(content, &report); err != nil {
		t.Fatalf("decode report: %v", err)
	}
	return report
}

func TestAuthExecRunsTheCommandWithPrivatePackageClientConfiguration(t *testing.T) {
	t.Parallel()
	binary := buildMazeBinary(t)
	report := filepath.Join(t.TempDir(), "report.json")
	command := execCommand(t, binary, execBackend(t), "report", report, 3)
	var stdout, stderr bytes.Buffer
	command.Stdout, command.Stderr = &stdout, &stderr

	err := command.Run()
	var exitError *exec.ExitError
	if !errors.As(err, &exitError) || exitError.ExitCode() != 3 {
		t.Fatalf("maze exit = %v, want the command's status 3\nstderr: %s", err, stderr.String())
	}
	if strings.Contains(stdout.String()+stderr.String(), execToken) || stderr.Len() != 0 {
		t.Fatalf("stdout = %q, stderr = %q", stdout.String(), stderr.String())
	}
	child := readExecChildReport(t, report)
	index := "https://__token__:" + execToken + "@pkg.packagemaze.com/acme/pypi/simple/"
	if child.Env["MAZE_TOKEN"] != execToken || child.Env["YARN_NPM_AUTH_TOKEN"] != "" ||
		child.Env["COREPACK_NPM_REGISTRY"] != "https://pkg.packagemaze.com/acme/npm" ||
		child.Env["PIP_INDEX_URL"] != index || child.Env["UV_DEFAULT_INDEX"] != index {
		t.Fatalf("command environment = %#v", child.Env)
	}
	if _, inherited := child.Env["PIP_EXTRA_INDEX_URL"]; inherited {
		t.Fatalf("an inherited extra index reached the command")
	}
	if child.Npmrc != "registry=https://pkg.packagemaze.com/acme/npm/\nreplace-registry-host=npmjs\n//pkg.packagemaze.com/acme/npm/:_authToken=${MAZE_TOKEN}\n" {
		t.Fatalf("npmrc = %q", child.Npmrc)
	}
	if runtime.GOOS != "windows" && (child.NpmrcMode != 0o600 || child.DirMode != 0o700) {
		t.Fatalf("modes: file %o, dir %o", child.NpmrcMode, child.DirMode)
	}
	if _, err := os.Stat(filepath.Dir(child.Env["NPM_CONFIG_USERCONFIG"])); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("private configuration was not removed: %v", err)
	}
}

func TestAuthExecRemovesItsConfigurationWhenSignalled(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no SIGTERM to send")
	}
	t.Parallel()
	binary := buildMazeBinary(t)
	report := filepath.Join(t.TempDir(), "report.json")
	command := execCommand(t, binary, execBackend(t), "wait", report, 0)
	if err := command.Start(); err != nil {
		t.Fatalf("start maze: %v", err)
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		if _, err := os.Stat(report); err == nil {
			break
		}
		if time.Now().After(deadline) {
			_ = command.Process.Kill()
			t.Fatalf("the command never started")
		}
		time.Sleep(20 * time.Millisecond)
	}
	child := readExecChildReport(t, report)
	if err := command.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("signal maze: %v", err)
	}
	err := command.Wait()
	var exitError *exec.ExitError
	if !errors.As(err, &exitError) || exitError.ExitCode() != 128+int(syscall.SIGTERM) {
		t.Fatalf("maze exit = %v, want %d", err, 128+int(syscall.SIGTERM))
	}
	if _, err := os.Stat(filepath.Dir(child.Env["NPM_CONFIG_USERCONFIG"])); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("private configuration was not removed: %v", err)
	}
}

func TestAuthExecPersistsHexCacheAndNeverWritesCanaryToken(t *testing.T) {
	t.Parallel()
	const canaryToken = "maze_ci_hex_e2e_canary_8b1e4d9a"
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))

	var keyFetches atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method == http.MethodGet && request.URL.Path == "/acme/hex/public_key" {
			if request.Header.Get("Authorization") != "Bearer "+canaryToken {
				writer.WriteHeader(http.StatusUnauthorized)
				return
			}
			keyFetches.Add(1)
			_, _ = io.WriteString(writer, pubPEM)
			return
		}
		_, _ = io.Copy(io.Discard, request.Body)
		writer.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(writer, `{"artifact_protocol":"hex","build_number":7,"expires_at":"2030-01-01T00:00:00Z","feed":"acme/hex","feed_base_url":"http://`+request.Host+`/acme/hex","purpose":"install","scopes":["read"],"token":"`+canaryToken+`","token_type":"Bearer"}`)
	}))
	defer server.Close()

	binary := buildMazeBinary(t)
	cacheRoot := t.TempDir()
	// Ensure macOS os.UserCacheDir ($HOME/Library/Caches) has a writable base.
	if err := os.MkdirAll(filepath.Join(cacheRoot, "Library", "Caches"), 0o700); err != nil {
		t.Fatal(err)
	}

	const hexConfigCanary = "canary_hex_user_secret_e2e_4f9c2a"
	runOnce := func(reportName string, mode string) execChildReport {
		report := filepath.Join(t.TempDir(), reportName)
		cmd := exec.Command(binary, "auth", "exec",
			"--api-url", server.URL+"/v1", "--allow-insecure-localhost", "--provider", "oidc",
			"--feed", "acme/hex", "--purpose", "install",
			"--", os.Args[0], "-test.run=^$")
		for _, entry := range os.Environ() {
			name, _, _ := strings.Cut(entry, "=")
			upper := strings.ToUpper(name)
			if upper == "GITHUB_ACTIONS" || upper == "CIRCLECI" || strings.HasPrefix(upper, "MAZE_") ||
				upper == "XDG_CACHE_HOME" || upper == "LOCALAPPDATA" || upper == "HOME" {
				continue
			}
			cmd.Env = append(cmd.Env, entry)
		}
		cmd.Env = append(cmd.Env,
			"HOME="+cacheRoot,
			"XDG_CACHE_HOME="+cacheRoot,
			"LOCALAPPDATA="+cacheRoot,
			"MAZE_OIDC_TOKEN=platform-identity-token",
			execChildModeEnv+"="+mode,
			execChildReportEnv+"="+report,
			execChildExitEnv+"=0",
			execChildCanaryEnv+"="+hexConfigCanary,
		)
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("maze auth exec failed: %v\nstdout: %s\nstderr: %s", err, stdout.String(), stderr.String())
		}
		if strings.Contains(stdout.String()+stderr.String(), canaryToken) {
			t.Fatalf("canary Token leaked to stdout/stderr")
		}
		return readExecChildReport(t, report)
	}

	first := runOnce("run1.json", "report")
	if keyFetches.Load() != 1 {
		t.Fatalf("run 1 key fetches = %d, want 1", keyFetches.Load())
	}
	if first.Env["HEX_REPOS_KEY"] != canaryToken {
		t.Fatalf("HEX_REPOS_KEY was not set to canary Token")
	}
	if _, err := os.Stat(first.Env["REBAR_GLOBAL_CONFIG_DIR"]); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("ephemeral REBAR_GLOBAL_CONFIG_DIR was not removed: %v", err)
	}
	if _, err := os.Stat(first.Env["HEX_HOME"]); err != nil {
		t.Fatalf("persistent HEX_HOME missing after exit: %v", err)
	}
	if _, err := os.Stat(first.Env["REBAR_CACHE_DIR"]); err != nil {
		t.Fatalf("persistent REBAR_CACHE_DIR missing after exit: %v", err)
	}

	second := runOnce("run2.json", "report")
	if keyFetches.Load() != 1 {
		t.Fatalf("run 2 key fetches = %d, want 1 (cached public_key.pem)", keyFetches.Load())
	}
	if second.Env["HEX_HOME"] != first.Env["HEX_HOME"] || second.Env["REBAR_CACHE_DIR"] != first.Env["REBAR_CACHE_DIR"] {
		t.Fatalf("run 2 did not reuse persistent cache dirs: first=%v second=%v", first.Env, second.Env)
	}
	if second.Env["REBAR_GLOBAL_CONFIG_DIR"] == first.Env["REBAR_GLOBAL_CONFIG_DIR"] {
		t.Fatalf("REBAR_GLOBAL_CONFIG_DIR was not isolated per run")
	}

	// Run 3 writes a canary secret directly into $HEX_HOME/hex.config; maze must
	// restore the clean zero-secret hex.config before exiting.
	_ = runOnce("run3.json", "dirty-hex-config")

	// Scan every byte of every file under the persistent cache root for both canary secrets.
	var scanned int
	err = filepath.WalkDir(cacheRoot, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil || entry.IsDir() {
			return walkErr
		}
		scanned++
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if bytes.Contains(data, []byte(canaryToken)) {
			t.Errorf("canary Token persisted in %s", path)
		}
		if bytes.Contains(data, []byte(hexConfigCanary)) {
			t.Errorf("hex.config canary secret persisted in %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if scanned < 2 {
		t.Fatalf("expected at least public_key.pem and hex.config under cache root, scanned %d file(s)", scanned)
	}
}

func TestAuthExecPassesStderrDirectlyThroughForCachedHexFeed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses POSIX sh background process holding stderr")
	}
	t.Parallel()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method == http.MethodGet && request.URL.Path == "/acme/hex/public_key" {
			_, _ = io.WriteString(writer, pubPEM)
			return
		}
		_, _ = io.Copy(io.Discard, request.Body)
		writer.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(writer, `{"artifact_protocol":"hex","build_number":7,"expires_at":"2030-01-01T00:00:00Z","feed":"acme/hex","feed_base_url":"http://`+request.Host+`/acme/hex","purpose":"install","scopes":["read"],"token":"`+execToken+`","token_type":"Bearer"}`)
	}))
	defer server.Close()

	binary := buildMazeBinary(t)
	cacheRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(cacheRoot, "Library", "Caches"), 0o700); err != nil {
		t.Fatal(err)
	}

	buildEnv := func() []string {
		var env []string
		for _, entry := range os.Environ() {
			name, _, _ := strings.Cut(entry, "=")
			upper := strings.ToUpper(name)
			if upper == "GITHUB_ACTIONS" || upper == "CIRCLECI" || strings.HasPrefix(upper, "MAZE_") ||
				upper == "XDG_CACHE_HOME" || upper == "LOCALAPPDATA" || upper == "HOME" {
				continue
			}
			env = append(env, entry)
		}
		return append(env,
			"HOME="+cacheRoot,
			"XDG_CACHE_HOME="+cacheRoot,
			"LOCALAPPDATA="+cacheRoot,
			"MAZE_OIDC_TOKEN=platform-identity-token",
		)
	}

	// Warm the per-Feed public_key.pem cache.
	warm := exec.Command(binary, "auth", "exec",
		"--api-url", server.URL+"/v1", "--allow-insecure-localhost", "--provider", "oidc",
		"--feed", "acme/hex", "--purpose", "install",
		"--", "sh", "-c", "exit 0")
	warm.Env = buildEnv()
	if out, err := warm.CombinedOutput(); err != nil {
		t.Fatalf("warm run failed: %v\n%s", err, out)
	}

	// Run a cached-key command that leaves a background child holding stderr open.
	// Wire maze's stderr to an actual *os.File so the test itself does not create
	// a pipe; if maze wrapped stderr in a pipe, it would block for the full 5s.
	stderrFile, err := os.Create(filepath.Join(t.TempDir(), "stderr.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stderrFile.Close() }()
	pidFile := filepath.Join(t.TempDir(), "bg.pid")
	t.Cleanup(func() {
		raw, readErr := os.ReadFile(pidFile)
		if readErr != nil {
			return
		}
		if pid, parseErr := strconv.Atoi(strings.TrimSpace(string(raw))); parseErr == nil && pid > 0 {
			if proc, findErr := os.FindProcess(pid); findErr == nil {
				_ = proc.Kill()
			}
		}
	})

	cmd := exec.Command(binary, "auth", "exec",
		"--api-url", server.URL+"/v1", "--allow-insecure-localhost", "--provider", "oidc",
		"--feed", "acme/hex", "--purpose", "install",
		"--", "sh", "-c", `sleep 5 >/dev/null 2>&2 & echo $! > "$1"; exit 0`, "sh", pidFile)
	cmd.Env = buildEnv()
	cmd.Stderr = stderrFile
	start := time.Now()
	if err := cmd.Run(); err != nil {
		t.Fatalf("cached hex run failed: %v", err)
	}
	if elapsed := time.Since(start); elapsed >= 3*time.Second {
		t.Fatalf("maze auth exec blocked for %v waiting on background child holding stderr", elapsed)
	}
}
