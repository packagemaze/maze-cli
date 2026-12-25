package hex

import (
	"errors"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/packagemaze/maze-cli/internal/clientconfig"
)

const token = "maze_ci_hex_secret"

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

func TestContributorConfiguresHexAndRebar3InSeparatePrivateDirectories(t *testing.T) {
	files := recordedFiles{}
	contribution, err := Contributor(func(reference string, feedURL *url.URL, with string) (string, error) {
		if reference != "acme/hex" || feedURL.String() != "https://pkg.packagemaze.com/acme/hex" || with != token {
			t.Errorf("public key asked for %s at %s", reference, feedURL)
		}
		return "PEM\n", nil
	})(clientconfig.Request{Feeds: []clientconfig.Feed{hexFeed(t, "acme/hex")}, Token: token, Files: files})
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

func TestContributorFailsBeforeConfiguringPartOfTheClients(t *testing.T) {
	one := []clientconfig.Feed{hexFeed(t, "acme/hex")}
	noKey := func(string, *url.URL, string) (string, error) { return "", errors.New("no key") }
	files := recordedFiles{}
	if _, err := Contributor(noKey)(clientconfig.Request{Feeds: one, Token: token, Files: files}); err == nil || err.Error() != "no key" {
		t.Errorf("key failure: err = %v", err)
	}
	two := append(one, hexFeed(t, "acme/hex2"))
	if _, err := Contributor(fixedKey)(clientconfig.Request{Feeds: two, Token: token, Files: files}); err == nil || !strings.Contains(err.Error(), "one Hex Feed at a time") {
		t.Errorf("two Feeds: err = %v", err)
	}
	if len(files) != 0 {
		t.Errorf("files written before a failure: %v", files)
	}
	if _, err := Contributor(fixedKey)(clientconfig.Request{Feeds: one, Token: token, Files: fullDisk{}}); err == nil || err.Error() != "disk full" {
		t.Errorf("write failure: err = %v", err)
	}
}
