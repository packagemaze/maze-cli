// Package nugetrepo describes a PackageMaze Feed to NuGet-protocol package
// clients: dotnet, MSBuild, and nuget.exe. It is what maze auth exec and maze
// auth docker-bundle share, so both configure the clients the same way.
//
// Three facts about the clients shape the configuration:
//
//   - RestoreConfigFile is an MSBuild property, and MSBuild reads properties
//     from the environment. It makes every restore read one file in place of
//     the project's, the user's, and the machine's NuGet.Config. Commands that
//     do not restore through MSBuild ignore it, so they need the file named.
//   - A NuGet.Config expands %NAME% on every operating system, so the file
//     refers to the Token and never holds it.
//   - NuGetPackageSourceCredentials_<source name> gives a source of that name
//     its credential in any NuGet.Config, and wins over the file's own. The
//     name is part of a variable name, so it has only characters a POSIX shell
//     can export.
package nugetrepo

import (
	"encoding/xml"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/packagemaze/maze-cli/internal/endpoint"
)

const (
	// TokenEnv is the variable the configuration file refers to.
	TokenEnv = endpoint.DefaultTokenEnv
	// ConfigFileEnv points every MSBuild restore at the configuration file.
	ConfigFileEnv = "RestoreConfigFile"
	// ConfigFile is the configuration file's name.
	ConfigFile = "NuGet.Config"

	apiKeyEnv            = "NUGET_API_KEY"
	credentialsEnvPrefix = "NuGetPackageSourceCredentials_"
	sourceName           = "packagemaze"
	username             = "__token__"
)

// Var is one environment variable.
type Var struct {
	Name  string
	Value string
}

// Source is one Feed as a NuGet package source.
type Source struct {
	Name string
	// URL is the Feed's NuGet v3 service index.
	URL string
}

// Sources names the Feeds in order: packagemaze, packagemaze_2, and so on. A
// Feed URL is https://<host>/<organization>/<feed>; any other shape is refused,
// because the service index under it would be a guess.
func Sources(feedURLs ...*url.URL) ([]Source, error) {
	sources := make([]Source, 0, len(feedURLs))
	for index, feedURL := range feedURLs {
		base := strings.TrimRight(feedURL.String(), "/")
		if _, _, ok := endpoint.SplitFeedSlug(strings.Trim(feedURL.Path, "/")); !ok {
			return nil, fmt.Errorf("PackageMaze returned %s, which is not a NuGet Feed URL of the form https://<host>/<organization>/<feed>", base)
		}
		name := sourceName
		if index > 0 {
			name += "_" + strconv.Itoa(index+1)
		}
		sources = append(sources, Source{Name: name, URL: base + "/v3/index.json"})
	}
	return sources, nil
}

// Config is the NuGet.Config. The cleared sections drop anything NuGet would
// merge in, and mapping every package ID to the Feeds stops a source added on
// the command line or by a project from serving a package. NuGet rejects a
// <clear /> in packageSourceCredentials. The file never sets
// allowInsecureConnections or disableTLSCertificateValidation, so NuGet's own
// checks of the connection stay on.
func Config(sources []Source) string {
	var add, credentials, mapping strings.Builder
	for _, source := range sources {
		fmt.Fprintf(&add, "    <add key=\"%s\" value=\"%s\" protocolVersion=\"3\" />\n", source.Name, attribute(source.URL))
		fmt.Fprintf(&credentials, "    <%s>\n", source.Name)
		fmt.Fprintf(&credentials, "      <add key=\"Username\" value=\"%s\" />\n", username)
		fmt.Fprintf(&credentials, "      <add key=\"ClearTextPassword\" value=\"%%%s%%\" />\n", TokenEnv)
		credentials.WriteString("      <add key=\"ValidAuthenticationTypes\" value=\"basic\" />\n")
		fmt.Fprintf(&credentials, "    </%s>\n", source.Name)
		fmt.Fprintf(&mapping, "    <packageSource key=\"%s\">\n      <package pattern=\"*\" />\n    </packageSource>\n", source.Name)
	}
	return `<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <clear />
` + add.String() + `  </packageSources>
  <disabledPackageSources>
    <clear />
  </disabledPackageSources>
  <packageSourceCredentials>
` + credentials.String() + `  </packageSourceCredentials>
  <packageSourceMapping>
    <clear />
` + mapping.String() + `  </packageSourceMapping>
</configuration>
`
}

// Variables carry the Token to the clients as the credential of each source,
// which a push uses too.
func Variables(sources []Source, token string) []Var {
	vars := make([]Var, 0, len(sources))
	for _, source := range sources {
		vars = append(vars, Var{
			Name:  credentialsEnvPrefix + source.Name,
			Value: "Username=" + username + ";Password=" + token + ";ValidAuthenticationTypes=Basic",
		})
	}
	return vars
}

// Cleared lists inherited variables to remove. MSBuild reads the first two as
// properties that replace or add to the file's package sources. NuGet 7.6 and
// later send the API key to whichever server a push names, and a Feed takes it
// in place of the source's credential, so a key for another registry would
// reach the Feed and be refused.
func Cleared() []string {
	return []string{"RestoreSources", "RestoreAdditionalProjectSources", apiKeyEnv}
}

func attribute(value string) string {
	var out strings.Builder
	// A strings.Builder does not fail to write.
	_ = xml.EscapeText(&out, []byte(value))
	return out.String()
}
