// Package pypi renders Docker BuildKit secret bundle scripts for PyPI-protocol
// PackageMaze Feeds.
package pypi

import (
	"fmt"
	"strings"

	"github.com/packagemaze/maze-cli/internal/dockerbundle"
)

// Render builds a POSIX sh script that writes a temporary pip.conf for the
// Feed's Simple API URL, exports PIP_CONFIG_FILE, PIP_INDEX_URL, UV_INDEX_URL,
// and UV_DEFAULT_INDEX, and removes the temporary directory when the Dockerfile
// RUN shell exits.
func Render(req dockerbundle.Request) (string, error) {
	scheme := req.Feed.BaseURL.Scheme
	authPath := dockerbundle.AuthPath(req.Feed.BaseURL)
	var b strings.Builder
	b.WriteString(dockerbundle.CleanupPreamble("PACKAGEMAZE_PIP_CONFIG_DIR"))
	fmt.Fprintf(&b, "PACKAGEMAZE_PYPI_TOKEN=%s\n", dockerbundle.ShellQuote(req.Token))
	fmt.Fprintf(&b, "PACKAGEMAZE_PYPI_INDEX_SCHEME=%s\n", dockerbundle.ShellQuote(scheme))
	fmt.Fprintf(&b, "PACKAGEMAZE_PYPI_AUTH_PATH=%s\n", dockerbundle.ShellQuote(authPath))
	b.WriteString(`printf '[global]\nindex-url = %s://__token__:%s@%s/simple/\n' "$PACKAGEMAZE_PYPI_INDEX_SCHEME" "$PACKAGEMAZE_PYPI_TOKEN" "$PACKAGEMAZE_PYPI_AUTH_PATH" > "$PACKAGEMAZE_PIP_CONFIG_DIR/pip.conf"` + "\n")
	b.WriteString(`export PIP_CONFIG_FILE="$PACKAGEMAZE_PIP_CONFIG_DIR/pip.conf"` + "\n")
	b.WriteString(`export PIP_INDEX_URL="${PACKAGEMAZE_PYPI_INDEX_SCHEME}://__token__:${PACKAGEMAZE_PYPI_TOKEN}@${PACKAGEMAZE_PYPI_AUTH_PATH}/simple/"` + "\n")
	b.WriteString(`export UV_INDEX_URL="$PIP_INDEX_URL"` + "\n")
	b.WriteString(`export UV_DEFAULT_INDEX="$PIP_INDEX_URL"` + "\n")
	b.WriteString("unset PACKAGEMAZE_PYPI_TOKEN\n")
	return b.String(), nil
}
