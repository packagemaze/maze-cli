// Package nuget renders Docker BuildKit secret bundle scripts for
// NuGet-protocol PackageMaze Feeds.
package nuget

import (
	"fmt"
	"strings"

	"github.com/packagemaze/maze-cli/internal/dockerbundle"
	"github.com/packagemaze/maze-cli/internal/nugetrepo"
)

const configDirVar = "PACKAGEMAZE_NUGET_CONFIG_DIR"

// Render builds a POSIX sh script that writes a NuGet.Config to a temporary
// directory, points every MSBuild restore at it, exports the variables that
// carry the Token, and removes the directory when the Dockerfile RUN shell
// exits. The NuGet.Config refers to the Token's variable and never holds it.
func Render(req dockerbundle.Request) (string, error) {
	sources, err := nugetrepo.Sources(req.Feed.BaseURL)
	if err != nil {
		return "", err
	}
	config := `"$` + configDirVar + `/` + nugetrepo.ConfigFile + `"`
	var b strings.Builder
	b.WriteString(dockerbundle.CleanupPreamble(configDirVar))
	fmt.Fprintf(&b, "(\n  umask 077\n  printf '%%s' %s > %s\n)\n", dockerbundle.ShellQuote(nugetrepo.Config(sources)), config)
	fmt.Fprintf(&b, "export %s=%s\n", nugetrepo.ConfigFileEnv, config)
	fmt.Fprintf(&b, "export %s=%s\n", nugetrepo.TokenEnv, dockerbundle.ShellQuote(req.Token))
	for _, v := range nugetrepo.Variables(sources, req.Token) {
		fmt.Fprintf(&b, "export %s=%s\n", v.Name, dockerbundle.ShellQuote(v.Value))
	}
	fmt.Fprintf(&b, "unset %s\n", strings.Join(nugetrepo.Cleared(), " "))
	return b.String(), nil
}
