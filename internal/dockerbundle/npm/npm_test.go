package npm

import (
	"net/url"
	"os/exec"
	"runtime"
	"strings"
	"testing"

	"github.com/packagemaze/maze-cli/internal/dockerbundle"
)

func TestRenderWritesScopedNpmrcAndCleansUpOnExit(t *testing.T) {
	baseURL, err := url.Parse("https://pkg.packagemaze.com/acme/npm/")
	if err != nil {
		t.Fatal(err)
	}
	script, err := Render(dockerbundle.Request{
		Feed: dockerbundle.Feed{
			Reference: "acme/npm",
			BaseURL:   baseURL,
			Protocol:  "npm",
		},
		Token:    "pm_test_npm_token-1",
		SecretID: "packagemaze_npm",
	})
	if err != nil {
		t.Fatalf("Render returned error: %v", err)
	}
	for _, want := range []string{
		"PACKAGEMAZE_NPM_TOKEN='pm_test_npm_token-1'",
		"PACKAGEMAZE_NPM_FEED_URL='https://pkg.packagemaze.com/acme/npm/'",
		"PACKAGEMAZE_NPM_AUTH_PATH='pkg.packagemaze.com/acme/npm'",
		"replace-registry-host=npmjs",
		"export NPM_CONFIG_USERCONFIG=",
		"export COREPACK_NPM_REGISTRY=",
		"unset PACKAGEMAZE_NPM_TOKEN",
		"trap packagemaze_docker_cleanup EXIT",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("script missing %q:\n%s", want, script)
		}
	}
	if strings.Contains(script, "replace-registry-host=always") {
		t.Fatalf("script must not emit replace-registry-host=always:\n%s", script)
	}

	if runtime.GOOS == "windows" {
		return
	}
	shPath, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh not available")
	}
	checkCmd := script + `
printf 'USERCONFIG=%s\n' "$NPM_CONFIG_USERCONFIG"
printf 'COREPACK=%s\n' "$COREPACK_NPM_REGISTRY"
printf 'TOKEN_LEFT=%s\n' "${PACKAGEMAZE_NPM_TOKEN:-}"
cat "$NPM_CONFIG_USERCONFIG"
`
	out, err := exec.Command(shPath, "-ec", checkCmd).CombinedOutput()
	if err != nil {
		t.Fatalf("executing rendered script failed: %v\n%s", err, string(out))
	}
	text := string(out)
	for _, want := range []string{
		"COREPACK=https://pkg.packagemaze.com/acme/npm/",
		"TOKEN_LEFT=\n",
		"registry=https://pkg.packagemaze.com/acme/npm/",
		"replace-registry-host=npmjs",
		"//pkg.packagemaze.com/acme/npm/:_authToken=pm_test_npm_token-1",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("shell execution output missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "replace-registry-host=always") {
		t.Fatalf("rendered npmrc must not set replace-registry-host=always:\n%s", text)
	}
}
