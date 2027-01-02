// Package npm renders Docker BuildKit secret bundle scripts for npm-protocol
// PackageMaze Feeds.
package npm

import (
	"fmt"
	"strings"

	"github.com/packagemaze/maze-cli/internal/dockerbundle"
)

// Render builds a POSIX sh script that writes a temporary npmrc scoped to the
// Feed URL, exports NPM_CONFIG_USERCONFIG and COREPACK_NPM_REGISTRY, and cleans
// up the temporary directory when the Dockerfile RUN shell exits.
//
// replace-registry-host stays at npmjs so npm rewrites public npmjs.com
// lockfile tarball hosts to the Feed without doubling the path prefix on
// PackageMaze artifact URLs.
func Render(req dockerbundle.Request) (string, error) {
	feedURL := strings.TrimRight(req.Feed.BaseURL.String(), "/") + "/"
	authPath := dockerbundle.AuthPath(req.Feed.BaseURL)
	var b strings.Builder
	b.WriteString(dockerbundle.CleanupPreamble("PACKAGEMAZE_NPM_CONFIG_DIR"))
	fmt.Fprintf(&b, "PACKAGEMAZE_NPM_TOKEN=%s\n", dockerbundle.ShellQuote(req.Token))
	fmt.Fprintf(&b, "PACKAGEMAZE_NPM_FEED_URL=%s\n", dockerbundle.ShellQuote(feedURL))
	fmt.Fprintf(&b, "PACKAGEMAZE_NPM_AUTH_PATH=%s\n", dockerbundle.ShellQuote(authPath))
	b.WriteString(`printf 'registry=%s\nreplace-registry-host=npmjs\n//%s/:_authToken=%s\n' "$PACKAGEMAZE_NPM_FEED_URL" "$PACKAGEMAZE_NPM_AUTH_PATH" "$PACKAGEMAZE_NPM_TOKEN" > "$PACKAGEMAZE_NPM_CONFIG_DIR/npmrc"` + "\n")
	b.WriteString(`export NPM_CONFIG_USERCONFIG="$PACKAGEMAZE_NPM_CONFIG_DIR/npmrc"` + "\n")
	b.WriteString(`export COREPACK_NPM_REGISTRY="$PACKAGEMAZE_NPM_FEED_URL"` + "\n")
	b.WriteString("unset PACKAGEMAZE_NPM_TOKEN\n")
	return b.String(), nil
}
