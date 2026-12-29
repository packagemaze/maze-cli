// Package nuget configures NuGet-protocol package clients (dotnet, MSBuild,
// and nuget.exe) for a command, with the Feeds as their only package sources.
package nuget

import (
	"net/url"

	"github.com/packagemaze/maze-cli/internal/clientconfig"
	"github.com/packagemaze/maze-cli/internal/nugetrepo"
)

// Contribute writes a private NuGet.Config, points every MSBuild restore at
// it, and sets the variables that carry the Token. The global packages folder
// stays where it is, so a build after the command finds what it restored.
func Contribute(request clientconfig.Request) (clientconfig.Contribution, error) {
	feedURLs := make([]*url.URL, 0, len(request.Feeds))
	for _, feed := range request.Feeds {
		feedURLs = append(feedURLs, feed.BaseURL)
	}
	sources, err := nugetrepo.Sources(feedURLs...)
	if err != nil {
		return clientconfig.Contribution{}, err
	}
	config, err := request.Files.Write("nuget/"+nugetrepo.ConfigFile, []byte(nugetrepo.Config(sources)))
	if err != nil {
		return clientconfig.Contribution{}, err
	}
	set := []clientconfig.Var{{Name: nugetrepo.ConfigFileEnv, Value: config}}
	for _, v := range nugetrepo.Variables(sources, request.Token) {
		set = append(set, clientconfig.Var{Name: v.Name, Value: v.Value})
	}
	return clientconfig.Contribution{Set: set, Clear: nugetrepo.Cleared()}, nil
}
