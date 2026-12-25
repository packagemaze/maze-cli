// Package hex configures Hex-protocol package clients (Hex in Mix, and
// Rebar3) for a command, with the Feed in place of their default repository.
package hex

import (
	"errors"
	"path/filepath"

	"github.com/packagemaze/maze-cli/internal/clientconfig"
	"github.com/packagemaze/maze-cli/internal/hexrepo"
)

// Contributor writes each client's file with the Feed's public key and sets
// the variables that carry the Feed URL and the Token. The clients' home and
// cache directories move into the private directory with those files.
//
// It takes one Feed: Rebar3 applies the repository variables to every
// repository it knows, so a second Feed would silently be the first one.
func Contributor(publicKey hexrepo.PublicKeySource) clientconfig.Contributor {
	return func(request clientconfig.Request) (clientconfig.Contribution, error) {
		if len(request.Feeds) != 1 {
			return clientconfig.Contribution{}, errors.New("Hex and Rebar3 can use one Hex Feed at a time; pass a single Hex --feed")
		}
		feed := request.Feeds[0]
		key, err := publicKey(feed.Reference, feed.BaseURL, request.Token)
		if err != nil {
			return clientconfig.Contribution{}, err
		}
		hexConfig, err := request.Files.Write("hex/"+hexrepo.HexConfigFile, []byte(hexrepo.HexConfig(feed.BaseURL, key)))
		if err != nil {
			return clientconfig.Contribution{}, err
		}
		rebarConfig, err := request.Files.Write("rebar3/"+hexrepo.RebarConfigFile, []byte(hexrepo.RebarConfig(feed.BaseURL, key)))
		if err != nil {
			return clientconfig.Contribution{}, err
		}
		// RebarConfigFile sits two directories below the one Rebar3 is given.
		rebarHome := filepath.Dir(filepath.Dir(filepath.Dir(rebarConfig)))
		set := []clientconfig.Var{
			{Name: hexrepo.HexHomeEnv, Value: filepath.Dir(hexConfig)},
			{Name: hexrepo.RebarConfigEnv, Value: rebarHome},
			{Name: hexrepo.RebarCacheEnv, Value: rebarHome},
		}
		for _, v := range hexrepo.Variables(feed.BaseURL, request.Token) {
			set = append(set, clientconfig.Var{Name: v.Name, Value: v.Value})
		}
		return clientconfig.Contribution{Set: set, Clear: hexrepo.Cleared()}, nil
	}
}
