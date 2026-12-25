package hex

import (
	"errors"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/packagemaze/maze-cli/internal/dockerbundle"
	"github.com/packagemaze/maze-cli/internal/hexrepo"
)

const (
	token = "pm_test_hex_token-1"
	// hostileKey stands in for a value that tries to leave the shell quoting
	// and the Erlang literal. A real key is encoded again before it gets here.
	hostileKey = "a'b\"c\\d\n$(touch pwned)`touch pwned`%s\n"
)

func render(t *testing.T, key string) string {
	t.Helper()
	baseURL, err := url.Parse("https://pkg.packagemaze.com/acme/hex/")
	if err != nil {
		t.Fatal(err)
	}
	source := func(string, *url.URL, string) (string, error) { return key, nil }
	script, err := Renderer(source)(dockerbundle.Request{
		Feed:  dockerbundle.Feed{Reference: "acme/hex", BaseURL: baseURL, Protocol: "hex"},
		Token: token,
	})
	if err != nil {
		t.Fatal(err)
	}
	return script
}

// runScript sources the rendered script and then runs commands, as a
// Dockerfile RUN step does, with TMPDIR under the returned directory.
func runScript(t *testing.T, script string, commands string) (string, string, error) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the bundle runs in a Linux image's sh")
	}
	shell, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh not available")
	}
	dir := t.TempDir()
	secret := filepath.Join(dir, "secret")
	temporary := filepath.Join(dir, "tmp")
	if err := errors.Join(os.WriteFile(secret, []byte(script), 0o600), os.Mkdir(temporary, 0o700)); err != nil {
		t.Fatal(err)
	}
	command := exec.Command(shell, "-c", ". "+dockerbundle.ShellQuote(secret)+" && "+commands)
	command.Dir = dir
	command.Env = []string{"PATH=" + os.Getenv("PATH"), "TMPDIR=" + temporary, "HEX_UNSAFE_REGISTRY=1", "HEX_UNSAFE_HTTPS=1", "REBAR_NO_VERIFY_REPO_ORIGIN=1"}
	output, err := command.CombinedOutput()
	if _, statErr := os.Stat(filepath.Join(dir, "pwned")); statErr == nil {
		t.Error("a value in the script ran as a command")
	}
	return string(output), temporary, err
}

func assertEmpty(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Errorf("left in the temporary directory: %v, err = %v", entries, err)
	}
}

func TestScriptWritesPrivateConfigurationAndRemovesIt(t *testing.T) {
	output, temporary, err := runScript(t, render(t, hostileKey), `
printf 'HEX=%s\n' "$(cat "$HEX_HOME/hex.config")"
printf 'REBAR=%s\n' "$(cat "$REBAR_GLOBAL_CONFIG_DIR/.config/rebar3/hex.config")"
echo "MODES=$(ls -ld "$HEX_HOME" "$HEX_HOME/hex.config" "$REBAR_GLOBAL_CONFIG_DIR/.config/rebar3/hex.config" | cut -c1-10 | tr '\n' ' ')"
echo "ENV=$HEX_TRUSTED_MIRROR_URL $HEX_REPOS_KEY $HEX_API_URL $HEX_API_KEY"
echo "UNSAFE=$HEX_UNSAFE_REGISTRY $HEX_NO_VERIFY_REPO_ORIGIN $HEX_UNSAFE_HTTPS ${REBAR_NO_VERIFY_REPO_ORIGIN:-}"
[ "$REBAR_CACHE_DIR" = "$REBAR_GLOBAL_CONFIG_DIR" ] && ! grep -r `+token+` "$PACKAGEMAZE_HEX_CONFIG_DIR" && echo NO_TOKEN_IN_FILES`)
	if err != nil {
		t.Fatalf("script failed: %v\n%s", err, output)
	}
	feed, err := url.Parse("https://pkg.packagemaze.com/acme/hex")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"HEX=" + hexrepo.HexConfig(feed, hostileKey),
		"REBAR=" + hexrepo.RebarConfig(feed, hostileKey),
		"MODES=drwx------ -rw------- -rw------- \n",
		"ENV=https://pkg.packagemaze.com/acme/hex " + token + " https://pkg.packagemaze.com/acme/hex/api " + token + "\n",
		"UNSAFE=0 0 0 \n",
		"NO_TOKEN_IN_FILES\n",
	} {
		if !strings.Contains(output, want) {
			t.Errorf("output is missing %q:\n%s", want, output)
		}
	}
	assertEmpty(t, temporary)
}

func TestScriptRemovesConfigurationWhenTheWrappedCommandFails(t *testing.T) {
	output, temporary, err := runScript(t, render(t, "PEM\n"), `test -f "$HEX_HOME/hex.config" && exit 7`)
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 7 {
		t.Fatalf("exit = %v, want the command's status 7\n%s", err, output)
	}
	assertEmpty(t, temporary)
}

func TestRendererFailsWithoutAPublicKey(t *testing.T) {
	source := func(string, *url.URL, string) (string, error) { return "", errors.New("no key") }
	script, err := Renderer(source)(dockerbundle.Request{Feed: dockerbundle.Feed{BaseURL: &url.URL{}}, Token: token})
	if err == nil || script != "" {
		t.Fatalf("script = %q, err = %v", script, err)
	}
}
