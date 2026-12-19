package pypi

import (
	"net/url"
	"os/exec"
	"runtime"
	"strings"
	"testing"

	"github.com/packagemaze/maze-cli/internal/dockerbundle"
)

func TestRenderWritesPipConfAndExportsIndexURLs(t *testing.T) {
	baseURL, err := url.Parse("https://pkg.packagemaze.com/acme/pypi/")
	if err != nil {
		t.Fatal(err)
	}
	script, err := Render(dockerbundle.Request{
		Feed: dockerbundle.Feed{
			Reference: "acme/pypi",
			BaseURL:   baseURL,
			Protocol:  "pypi",
		},
		Token:    "pm_test_pypi_token-1",
		SecretID: "packagemaze_pypi",
	})
	if err != nil {
		t.Fatalf("Render returned error: %v", err)
	}
	for _, want := range []string{
		"PACKAGEMAZE_PYPI_TOKEN='pm_test_pypi_token-1'",
		"PACKAGEMAZE_PYPI_INDEX_SCHEME='https'",
		"PACKAGEMAZE_PYPI_AUTH_PATH='pkg.packagemaze.com/acme/pypi'",
		"export PIP_CONFIG_FILE=",
		"export PIP_INDEX_URL=",
		"export UV_INDEX_URL=",
		"export UV_DEFAULT_INDEX=",
		"unset PACKAGEMAZE_PYPI_TOKEN",
		"trap packagemaze_docker_cleanup EXIT",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("script missing %q:\n%s", want, script)
		}
	}

	if runtime.GOOS == "windows" {
		return
	}
	shPath, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh not available")
	}
	checkCmd := script + `
printf 'PIP_INDEX=%s\n' "$PIP_INDEX_URL"
printf 'UV_INDEX=%s\n' "$UV_INDEX_URL"
printf 'UV_DEFAULT=%s\n' "$UV_DEFAULT_INDEX"
printf 'TOKEN_LEFT=%s\n' "${PACKAGEMAZE_PYPI_TOKEN:-}"
cat "$PIP_CONFIG_FILE"
`
	out, err := exec.Command(shPath, "-ec", checkCmd).CombinedOutput()
	if err != nil {
		t.Fatalf("executing rendered script failed: %v\n%s", err, string(out))
	}
	text := string(out)
	wantURL := "https://__token__:pm_test_pypi_token-1@pkg.packagemaze.com/acme/pypi/simple/"
	for _, want := range []string{
		"PIP_INDEX=" + wantURL,
		"UV_INDEX=" + wantURL,
		"UV_DEFAULT=" + wantURL,
		"TOKEN_LEFT=\n",
		"[global]\nindex-url = " + wantURL,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("shell execution output missing %q:\n%s", want, text)
		}
	}
}
