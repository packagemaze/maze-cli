package hex

import (
	"errors"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/packagemaze/maze-cli/internal/clientconfig"
	"github.com/packagemaze/maze-cli/internal/hexrepo"
)

const token = "maze_ci_hex_canary_secret_9f3c"

type recordedFiles map[string]string

func (files recordedFiles) Write(name string, content []byte) (string, error) {
	files[name] = string(content)
	return filepath.Join("private", filepath.FromSlash(name)), nil
}

type fullDisk struct{}

func (fullDisk) Write(string, []byte) (string, error) { return "", errors.New("disk full") }

func hexFeed(t *testing.T, reference string) clientconfig.Feed {
	t.Helper()
	feed, err := clientconfig.NewFeed(reference, "hex", "https://pkg.packagemaze.com/"+reference, false)
	if err != nil {
		t.Fatal(err)
	}
	return feed
}

func fixedKey(string, *url.URL, string) (string, error) { return "PEM\n", nil }

func TestContributorConfiguresHexAndRebar3InSeparatePrivateDirectoriesWithoutCache(t *testing.T) {
	files := recordedFiles{}
	contribution, err := Contributor(func(reference string, feedURL *url.URL, with string) (string, error) {
		if reference != "acme/hex" || feedURL.String() != "https://pkg.packagemaze.com/acme/hex" || with != token {
			t.Errorf("public key asked for %s at %s", reference, feedURL)
		}
		return "PEM\n", nil
	}, nil)(clientconfig.Request{Feeds: []clientconfig.Feed{hexFeed(t, "acme/hex")}, Token: token, Files: files})
	if err != nil {
		t.Fatal(err)
	}
	set := map[string]string{}
	for _, v := range contribution.Set {
		set[v.Name] = v.Value
	}
	rebar := filepath.Join("private", "rebar3")
	for name, want := range map[string]string{
		"HEX_HOME":                  filepath.Join("private", "hex"),
		"REBAR_GLOBAL_CONFIG_DIR":   rebar,
		"REBAR_CACHE_DIR":           rebar,
		"HEX_TRUSTED_MIRROR_URL":    "https://pkg.packagemaze.com/acme/hex",
		"HEX_REPOS_KEY":             token,
		"HEX_API_URL":               "https://pkg.packagemaze.com/acme/hex/api",
		"HEX_API_KEY":               token,
		"HEX_UNSAFE_REGISTRY":       "0",
		"HEX_NO_VERIFY_REPO_ORIGIN": "0",
		"HEX_UNSAFE_HTTPS":          "0",
	} {
		if set[name] != want {
			t.Errorf("%s = %q, want %q", name, set[name], want)
		}
	}
	if len(files) != 2 || !strings.Contains(files["hex/hex.config"], `public_key => <<"PEM\n">>`) ||
		!strings.Contains(files["rebar3/.config/rebar3/hex.config"], `repo_public_key => <<"PEM\n">>,repo_root_keys => undefined,repo_verify => true,repo_verify_origin => true`) {
		t.Errorf("files = %v", files)
	}
	for name, content := range files {
		if strings.Contains(content, token) {
			t.Errorf("%s holds the Token", name)
		}
	}
	if !strings.Contains(strings.Join(contribution.Clear, " "), "REBAR_NO_VERIFY_REPO_ORIGIN") {
		t.Errorf("cleared = %v", contribution.Clear)
	}
}

func TestContributorSeparatesEphemeralRebarConfigFromPersistentPerFeedCache(t *testing.T) {
	cacheRoot := t.TempDir()
	cache := &hexrepo.Cache{
		BaseDir: func() (string, error) { return cacheRoot, nil },
	}
	feed := hexFeed(t, "acme/hex")
	files := recordedFiles{}
	contribution, err := Contributor(fixedKey, cache)(clientconfig.Request{
		Feeds: []clientconfig.Feed{feed},
		Token: token,
		Files: files,
	})
	if err != nil {
		t.Fatal(err)
	}
	set := map[string]string{}
	for _, v := range contribution.Set {
		set[v.Name] = v.Value
	}
	feedDir := filepath.Join(cacheRoot, "packagemaze", "hex", hexrepo.FeedCacheKey(feed.BaseURL))
	wantHexHome := filepath.Join(feedDir, "hex")
	wantRebarCache := filepath.Join(feedDir, "rebar3")
	if set["HEX_HOME"] != wantHexHome {
		t.Errorf("HEX_HOME = %q, want %q", set["HEX_HOME"], wantHexHome)
	}
	if set["REBAR_CACHE_DIR"] != wantRebarCache {
		t.Errorf("REBAR_CACHE_DIR = %q, want %q", set["REBAR_CACHE_DIR"], wantRebarCache)
	}
	if set["REBAR_GLOBAL_CONFIG_DIR"] != filepath.Join("private", "rebar3") {
		t.Errorf("REBAR_GLOBAL_CONFIG_DIR = %q, want ephemeral private/rebar3", set["REBAR_GLOBAL_CONFIG_DIR"])
	}
	if _, wroteEphemeralHex := files["hex/hex.config"]; wroteEphemeralHex {
		t.Errorf("unexpected ephemeral hex.config when persistent cache succeeded")
	}
	if _, wroteEphemeralRebar := files["rebar3/.config/rebar3/hex.config"]; !wroteEphemeralRebar {
		t.Errorf("missing ephemeral rebar3 hex.config")
	}

	hexConfigPath := filepath.Join(wantHexHome, "hex.config")
	content, err := os.ReadFile(hexConfigPath)
	if err != nil || !strings.Contains(string(content), `public_key => <<"PEM\n">>`) {
		t.Fatalf("persistent hex.config = %q, err = %v", string(content), err)
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(hexConfigPath); err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("hex.config mode = %v, err = %v", info, err)
		}
		for _, dir := range []string{wantHexHome, wantRebarCache} {
			if info, err := os.Stat(dir); err != nil || info.Mode().Perm() != 0o700 {
				t.Errorf("%s mode = %v, err = %v", dir, info, err)
			}
		}
	}

	// Prove zero occurrences of the canary Token anywhere under the persistent cache root.
	err = filepath.WalkDir(cacheRoot, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil || entry.IsDir() {
			return walkErr
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if strings.Contains(string(data), token) {
			t.Errorf("canary Token persisted in %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestContributorFallsBackToEphemeralDirsWhenCacheDirFails(t *testing.T) {
	cache := &hexrepo.Cache{
		BaseDir: func() (string, error) { return "", errors.New("cache unavailable") },
	}
	files := recordedFiles{}
	contribution, err := Contributor(fixedKey, cache)(clientconfig.Request{
		Feeds: []clientconfig.Feed{hexFeed(t, "acme/hex")},
		Token: token,
		Files: files,
	})
	if err != nil {
		t.Fatal(err)
	}
	set := map[string]string{}
	for _, v := range contribution.Set {
		set[v.Name] = v.Value
	}
	if set["HEX_HOME"] != filepath.Join("private", "hex") ||
		set["REBAR_GLOBAL_CONFIG_DIR"] != filepath.Join("private", "rebar3") ||
		set["REBAR_CACHE_DIR"] != filepath.Join("private", "rebar3") {
		t.Fatalf("fallback env = %v", set)
	}
}

func TestContributorWithoutPublicKeyLeavesPersistentCacheUntouched(t *testing.T) {
	cacheRoot := t.TempDir()
	cache := &hexrepo.Cache{
		BaseDir: func() (string, error) { return cacheRoot, nil },
	}
	feed := hexFeed(t, "acme/hex")
	hexHome, err := cache.EnsureHexHome(feed.BaseURL, hexrepo.HexConfig(feed.BaseURL, "INSTALL_KEY\n"))
	if err != nil {
		t.Fatal(err)
	}
	files := recordedFiles{}
	contribution, err := Contributor(hexrepo.NoPublicKey, cache)(clientconfig.Request{
		Feeds: []clientconfig.Feed{feed},
		Token: token,
		Files: files,
	})
	if err != nil {
		t.Fatal(err)
	}
	set := map[string]string{}
	for _, v := range contribution.Set {
		set[v.Name] = v.Value
	}
	if set["HEX_HOME"] != filepath.Join("private", "hex") || set["REBAR_CACHE_DIR"] != filepath.Join("private", "rebar3") {
		t.Errorf("publish mode unexpectedly used persistent dirs: %v", set)
	}
	existing, err := os.ReadFile(filepath.Join(hexHome, "hex.config"))
	if err != nil || !strings.Contains(string(existing), "INSTALL_KEY") {
		t.Errorf("persistent hex.config was overwritten by publish mode: %q, err=%v", string(existing), err)
	}
}

func TestContributorFailsBeforeConfiguringPartOfTheClients(t *testing.T) {
	one := []clientconfig.Feed{hexFeed(t, "acme/hex")}
	noKey := func(string, *url.URL, string) (string, error) { return "", errors.New("no key") }
	files := recordedFiles{}
	if _, err := Contributor(noKey, nil)(clientconfig.Request{Feeds: one, Token: token, Files: files}); err == nil || err.Error() != "no key" {
		t.Errorf("key failure: err = %v", err)
	}
	two := append(one, hexFeed(t, "acme/hex2"))
	if _, err := Contributor(fixedKey, nil)(clientconfig.Request{Feeds: two, Token: token, Files: files}); err == nil || !strings.Contains(err.Error(), "one Hex Feed at a time") {
		t.Errorf("two Feeds: err = %v", err)
	}
	if len(files) != 0 {
		t.Errorf("files written before a failure: %v", files)
	}
	if _, err := Contributor(fixedKey, nil)(clientconfig.Request{Feeds: one, Token: token, Files: fullDisk{}}); err == nil || err.Error() != "disk full" {
		t.Errorf("write failure: err = %v", err)
	}
}
