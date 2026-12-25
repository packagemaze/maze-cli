// Package hex renders Docker BuildKit secret bundle scripts for Hex-protocol
// PackageMaze Feeds.
package hex

import (
	"fmt"
	"strings"

	"github.com/packagemaze/maze-cli/internal/dockerbundle"
	"github.com/packagemaze/maze-cli/internal/hexrepo"
)

const configDirVar = "PACKAGEMAZE_HEX_CONFIG_DIR"

// Renderer builds a POSIX sh script that writes the Hex and Rebar3 files with
// the Feed's public key to a temporary directory, exports the variables that
// point both clients at the Feed, and removes the directory when the
// Dockerfile RUN shell exits. The Token is only ever in the environment. The
// public key is fetched when the bundle is made, so the build does not have to.
func Renderer(publicKey hexrepo.PublicKeySource) dockerbundle.Renderer {
	return func(req dockerbundle.Request) (string, error) {
		key, err := publicKey(req.Feed.Reference, req.Feed.BaseURL, req.Token)
		if err != nil {
			return "", err
		}
		hexConfig := `"$` + configDirVar + `/hex/` + hexrepo.HexConfigFile + `"`
		rebarConfig := `"$` + configDirVar + `/rebar3/` + hexrepo.RebarConfigFile + `"`
		var b strings.Builder
		b.WriteString(dockerbundle.CleanupPreamble(configDirVar))
		b.WriteString("(\n  umask 077\n")
		fmt.Fprintf(&b, `  mkdir -p "$%s/hex" "$%s/rebar3/.config/rebar3"`+"\n", configDirVar, configDirVar)
		fmt.Fprintf(&b, "  printf '%%s' %s > %s\n", dockerbundle.ShellQuote(hexrepo.HexConfig(req.Feed.BaseURL, key)), hexConfig)
		fmt.Fprintf(&b, "  printf '%%s' %s > %s\n", dockerbundle.ShellQuote(hexrepo.RebarConfig(req.Feed.BaseURL, key)), rebarConfig)
		b.WriteString(")\n")
		fmt.Fprintf(&b, `export %s="$%s/hex"`+"\n", hexrepo.HexHomeEnv, configDirVar)
		fmt.Fprintf(&b, `export %s="$%s/rebar3"`+"\n", hexrepo.RebarConfigEnv, configDirVar)
		fmt.Fprintf(&b, `export %s="$%s/rebar3"`+"\n", hexrepo.RebarCacheEnv, configDirVar)
		for _, v := range hexrepo.Variables(req.Feed.BaseURL, req.Token) {
			fmt.Fprintf(&b, "export %s=%s\n", v.Name, dockerbundle.ShellQuote(v.Value))
		}
		fmt.Fprintf(&b, "unset %s\n", strings.Join(hexrepo.Cleared(), " "))
		return b.String(), nil
	}
}
