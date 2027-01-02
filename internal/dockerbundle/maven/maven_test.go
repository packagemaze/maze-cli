package maven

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

const token = "pm_test_maven_token-1"

func render(t *testing.T, feedURL string) (string, error) {
	t.Helper()
	baseURL, err := url.Parse(feedURL)
	if err != nil {
		t.Fatal(err)
	}
	return Render(dockerbundle.Request{
		Feed:  dockerbundle.Feed{Reference: "acme/jvm", BaseURL: baseURL, Protocol: "maven"},
		Token: token,
	})
}

// runScript sources the rendered script and then runs commands, as a
// Dockerfile RUN step does, with TMPDIR under the returned directory.
func runScript(t *testing.T, mavenArgs string, commands string) (string, string, error) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the bundle runs in a Linux image's sh")
	}
	shell, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh not available")
	}
	script, err := render(t, "https://pkg.packagemaze.com/acme/jvm/")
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
	command.Env = []string{"PATH=" + os.Getenv("PATH"), "TMPDIR=" + temporary, "MAVEN_ARGS=" + mavenArgs}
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
	output, temporary, err := runScript(t, "-T 4", `
set -- $MAVEN_ARGS
echo "THIRD=$3 EMPTY=$(tail -n 1 "$4")"
echo "FIRST=$1 LAST=$(echo "$MAVEN_ARGS" | rev | cut -c1-4 | rev)"
cat "$2" "$COURSIER_CREDENTIALS" "$COURSIER_MIRRORS"
echo "MODES=$(ls -l "$2" "$COURSIER_CREDENTIALS" "$COURSIER_MIRRORS" | cut -c1-10 | tr '\n' ' ')"
echo "ENV=$MAZE_TOKEN $COURSIER_REPOSITORIES"
cat "$MAZE_GRADLE_INIT_SCRIPT" "$SBT_CREDENTIALS" "${SBT_OPTS##*=}"
echo "HOLDING=$(grep -rl `+token+` "$PACKAGEMAZE_MAVEN_CONFIG_DIR" | xargs -n1 basename | sort | tr '\n' ' ')"`)
	if err != nil {
		t.Fatalf("script failed: %v\n%s", err, output)
	}
	for _, want := range []string{
		"THIRD=-gs EMPTY=<settings/>\n",
		"FIRST=-s LAST=-T 4\n",
		"<password>${env.MAZE_TOKEN}</password>",
		"packagemaze.password=" + token + "\n",
		"packagemaze.to=https://pkg.packagemaze.com/acme/jvm\n",
		"MODES=-rw------- -rw------- -rw------- \n",
		"ENV=" + token + " https://pkg.packagemaze.com/acme/jvm\n",
		"HOLDING=credentials.properties sbt-credentials \n",
		"new URI('https://pkg.packagemaze.com/acme/jvm')",
		"repository.authentication { basic(BasicAuthentication) }",
		"realm=PackageMaze\nhost=pkg.packagemaze.com\nuser=__token__\npassword=" + token + "\n",
		"[repositories]\n  local\n  packagemaze: https://pkg.packagemaze.com/acme/jvm\n",
	} {
		if !strings.Contains(output, want) {
			t.Errorf("output is missing %q:\n%s", want, output)
		}
	}
	script, err := render(t, "https://pkg.packagemaze.com/acme/jvm/")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(script, "-Daether.connector.http.preemptiveAuth.packagemaze=true") ||
		!strings.Contains(script, "-Daether.transport.http.preemptiveAuth.packagemaze=true") {
		t.Errorf("HTTPS docker-bundle script missing preemptiveAuth:\n%s", script)
	}
	httpScript, err := render(t, "http://127.0.0.1:8787/acme/jvm/")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(httpScript, "preemptiveAuth") || strings.Contains(httpScript, "BasicAuthentication") {
		t.Errorf("HTTP docker-bundle script unexpectedly enabled pre-emptive auth:\n%s", httpScript)
	}
	assertEmpty(t, temporary)
}

func TestScriptStopsWhenTheImagesMavenArgsBypassTheFeed(t *testing.T) {
	for mavenArgs, want := range map[string]string{
		"-Daether.connector.https.securityMode=insecure": "certificate",
		"-ps corp.xml":                      "other settings",
		"-ps=corp.xml":                      "other settings",
		"-T 4 -is=corp.xml":                 "other settings",
		"corp.xml -ps":                      "other settings",
		"-T 4\t-ps\tcorp.xml":               "other settings",
		"-T 4\n-is\ncorp.xml":               "other settings",
		"-Dfoo=a&b -ps corp.xml":            "other settings",
		"--inst=corp.xml":                   "other settings",
		"-T 4 --install-settings=corp.xml":  "other settings",
		"-Dmaven.project.settings=corp.xml": "other settings",
	} {
		output, temporary, err := runScript(t, mavenArgs, "echo RAN")
		if err == nil || strings.Contains(output, "RAN") || !strings.Contains(output, want) {
			t.Errorf("%s: err = %v, output = %s", mavenArgs, err, output)
		}
		assertEmpty(t, temporary)
	}
}

func TestScriptRemovesConfigurationWhenTheWrappedCommandFails(t *testing.T) {
	output, temporary, err := runScript(t, "", `test -f "$COURSIER_CREDENTIALS" && exit 7`)
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 7 {
		t.Fatalf("exit = %v, want the command's status 7\n%s", err, output)
	}
	assertEmpty(t, temporary)
}

func TestRenderRefusesAnotherFeedURL(t *testing.T) {
	if script, err := render(t, "https://pkg.packagemaze.com/acme/jvm/maven2"); err == nil || script != "" {
		t.Fatalf("script = %q, err = %v", script, err)
	}
}
