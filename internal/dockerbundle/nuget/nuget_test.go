package nuget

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
)

const token = "pm_test_nuget_token-1"

func render(t *testing.T, feedURL string) (string, error) {
	t.Helper()
	baseURL, err := url.Parse(feedURL)
	if err != nil {
		t.Fatal(err)
	}
	return Render(dockerbundle.Request{
		Feed:  dockerbundle.Feed{Reference: "acme/nuget", BaseURL: baseURL, Protocol: "nuget"},
		Token: token,
	})
}

// runScript sources the rendered script and then runs commands, as a
// Dockerfile RUN step does, with TMPDIR under the returned directory.
func runScript(t *testing.T, commands string) (string, string, error) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the bundle runs in a Linux image's sh")
	}
	shell, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh not available")
	}
	script, err := render(t, "https://pkg.packagemaze.com/acme/nuget/")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	secret := filepath.Join(dir, "secret")
	temporary := filepath.Join(dir, "tmp")
	if err := errors.Join(os.WriteFile(secret, []byte(script), 0o600), os.Mkdir(temporary, 0o700)); err != nil {
		t.Fatal(err)
	}
	command := exec.Command(shell, "-c", ". "+dockerbundle.ShellQuote(secret)+" && "+commands)
	command.Dir = dir
	command.Env = []string{"PATH=" + os.Getenv("PATH"), "TMPDIR=" + temporary, "RestoreSources=https://other.example/index.json", "NUGET_API_KEY=other"}
	output, err := command.CombinedOutput()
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
	output, temporary, err := runScript(t, `
cat "$RestoreConfigFile"
echo "MODE=$(ls -l "$RestoreConfigFile" | cut -c1-10)"
sh -c 'echo "ENV=$MAZE_TOKEN $NuGetPackageSourceCredentials_packagemaze CLEARED=${RestoreSources:-}${NUGET_API_KEY:-}"'
! grep -r `+token+` "$PACKAGEMAZE_NUGET_CONFIG_DIR" && echo NO_TOKEN_IN_FILES`)
	if err != nil {
		t.Fatalf("script failed: %v\n%s", err, output)
	}
	for _, want := range []string{
		`<add key="packagemaze" value="https://pkg.packagemaze.com/acme/nuget/v3/index.json" protocolVersion="3" />`,
		`<add key="ClearTextPassword" value="%MAZE_TOKEN%" />`,
		"MODE=-rw-------\n",
		"ENV=" + token + " Username=__token__;Password=" + token + ";ValidAuthenticationTypes=Basic CLEARED=\n",
		"NO_TOKEN_IN_FILES\n",
	} {
		if !strings.Contains(output, want) {
			t.Errorf("output is missing %q:\n%s", want, output)
		}
	}
	assertEmpty(t, temporary)
}

func TestScriptRemovesConfigurationWhenTheWrappedCommandFails(t *testing.T) {
	output, temporary, err := runScript(t, `test -f "$RestoreConfigFile" && exit 7`)
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 7 {
		t.Fatalf("exit = %v, want the command's status 7\n%s", err, output)
	}
	assertEmpty(t, temporary)
}

func TestRenderRefusesAnotherFeedURL(t *testing.T) {
	if script, err := render(t, "https://pkg.packagemaze.com/acme/nuget/v3/index.json"); err == nil || script != "" {
		t.Fatalf("script = %q, err = %v", script, err)
	}
}
