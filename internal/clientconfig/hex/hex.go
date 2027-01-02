// Package hex configures Hex-protocol package clients (Hex in Mix, and
// Rebar3) for a command, with the Feed in place of their default repository.
package hex

import (
	"errors"
	"path/filepath"

	"github.com/packagemaze/maze-cli/internal/clientconfig"
	"github.com/packagemaze/maze-cli/internal/hexrepo"
)

// Contributor writes each client's configuration with the Feed's public key
// and sets the variables that carry the Feed URL and the Token.
//
// Rebar3's global config directory (REBAR_GLOBAL_CONFIG_DIR) stays in the
// ephemeral private directory removed on exit, while REBAR_CACHE_DIR points to
// a persistent per-Feed cache directory when cache is available. Hex does not
// separate its cache home from HEX_HOME without altering XDG variables shared
// with Mix and other tools, so HEX_HOME points to the persistent per-Feed
// directory with hex.config written atomically (and holding no Token). When
// cache is unavailable or no public key is set (such as --purpose publish),
// both clients fall back to the ephemeral directory.
//
// It takes one Feed: Rebar3 applies the repository variables to every
// repository it knows, so a second Feed would silently be the first one.
func Contributor(publicKey hexrepo.PublicKeySource, cache *hexrepo.Cache) clientconfig.Contributor {
	return func(request clientconfig.Request) (clientconfig.Contribution, error) {
		if len(request.Feeds) != 1 {
			return clientconfig.Contribution{}, errors.New("Hex and Rebar3 can use one Hex Feed at a time; pass a single Hex --feed")
		}
		feed := request.Feeds[0]
		key, err := publicKey(feed.Reference, feed.BaseURL, request.Token)
		if err != nil {
			return clientconfig.Contribution{}, err
		}
		rebarConfig, err := request.Files.Write("rebar3/"+hexrepo.RebarConfigFile, []byte(hexrepo.RebarConfig(feed.BaseURL, key)))
		if err != nil {
			return clientconfig.Contribution{}, err
		}
		// RebarConfigFile sits two directories below the one Rebar3 is given.
		rebarHome := filepath.Dir(filepath.Dir(filepath.Dir(rebarConfig)))

		hexHome, rebarCache, err := resolveHexAndRebarCache(feed, key, rebarHome, cache, request.Files)
		if err != nil {
			return clientconfig.Contribution{}, err
		}
		set := []clientconfig.Var{
			{Name: hexrepo.HexHomeEnv, Value: hexHome},
			{Name: hexrepo.RebarConfigEnv, Value: rebarHome},
			{Name: hexrepo.RebarCacheEnv, Value: rebarCache},
		}
		for _, v := range hexrepo.Variables(feed.BaseURL, request.Token) {
			set = append(set, clientconfig.Var{Name: v.Name, Value: v.Value})
		}
		return clientconfig.Contribution{Set: set, Clear: hexrepo.Cleared()}, nil
	}
}

func resolveHexAndRebarCache(
	feed clientconfig.Feed,
	key string,
	rebarHome string,
	cache *hexrepo.Cache,
	files clientconfig.Files,
) (hexHome string, rebarCache string, err error) {
	hexConfigContent := hexrepo.HexConfig(feed.BaseURL, key)
	rebarCache = rebarHome
	if key != "" && cache != nil {
		if dir, cacheErr := cache.EnsureRebarCacheDir(feed.BaseURL); cacheErr == nil {
			rebarCache = dir
		}
		if dir, cacheErr := cache.EnsureHexHome(feed.BaseURL, hexConfigContent); cacheErr == nil {
			return dir, rebarCache, nil
		}
	}
	hexConfig, err := files.Write("hex/"+hexrepo.HexConfigFile, []byte(hexConfigContent))
	if err != nil {
		return "", "", err
	}
	return filepath.Dir(hexConfig), rebarCache, nil
}
