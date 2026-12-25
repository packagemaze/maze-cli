package hexrepo

import (
	"net/url"
	"slices"
	"testing"
)

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	parsed, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

func TestErlangBinaryEscapesEverythingThatCouldEndOrChangeTheLiteral(t *testing.T) {
	for value, want := range map[string]string{
		"":                        `<<"">>`,
		"plain":                   `<<"plain">>`,
		"-----BEGIN-----\nAB\n":   `<<"-----BEGIN-----\nAB\n">>`,
		`">>}. os:cmd("id"). \`:   `<<"\">>}. os:cmd(\"id\"). \\">>`,
		"a\r\tb\x00\x7f":          `<<"a\x{d}\x{9}b\x{0}\x{7f}">>`,
		"$(id) `id` 'x' ~s #{} %": "<<\"$(id) `id` 'x' ~s #{} %\">>",
		"\u00e9\u2028":            `<<"\x{c3}\x{a9}\x{e2}\x{80}\x{a8}">>`,
	} {
		if got := erlangBinary(value); got != want {
			t.Errorf("erlangBinary(%q) = %s, want %s", value, got, want)
		}
	}
}

func TestConfigurationReplacesTheRootKeysAndHoldsNoToken(t *testing.T) {
	feed := mustURL(t, "https://pkg.packagemaze.com/acme/hex/")
	if got, want := HexConfig(feed, "KEY\n"), `{'$repos',#{<<"hexpm">> => #{url => <<"https://pkg.packagemaze.com/acme/hex">>,public_key => <<"KEY\n">>,oauth_exchange => false}}}.`+"\n"; got != want {
		t.Errorf("HexConfig = %s\nwant        %s", got, want)
	}
	if got, want := RebarConfig(feed, "KEY\n"), `#{<<"hexpm">> => #{api_url => <<"https://pkg.packagemaze.com/acme/hex/api">>,repo_public_key => <<"KEY\n">>,repo_root_keys => undefined,repo_verify => true,repo_verify_origin => true}}.`+"\n"; got != want {
		t.Errorf("RebarConfig = %s\nwant          %s", got, want)
	}
}

func TestVariablesPointTheRepositoryAndTheAPIAtTheFeed(t *testing.T) {
	got := map[string]string{}
	for _, v := range Variables(mustURL(t, "https://pkg.packagemaze.com/acme/hex/"), "secret") {
		got[v.Name] = v.Value
	}
	want := map[string]string{
		"HEX_CDN":                "https://pkg.packagemaze.com/acme/hex",
		"HEX_TRUSTED_MIRROR_URL": "https://pkg.packagemaze.com/acme/hex",
		"HEX_REPOS_KEY":          "secret",
		"HEX_API_URL":            "https://pkg.packagemaze.com/acme/hex/api",
		"HEX_API_KEY":            "secret",
		// Set, because Hex falls back to mix.exs for a variable that is missing.
		"HEX_UNSAFE_REGISTRY":       "0",
		"HEX_NO_VERIFY_REPO_ORIGIN": "0",
		"HEX_UNSAFE_HTTPS":          "0",
	}
	if len(got) != len(want) {
		t.Fatalf("variables = %v", got)
	}
	for name, value := range want {
		if got[name] != value {
			t.Errorf("%s = %q, want %q", name, got[name], value)
		}
	}
	for _, name := range Cleared() {
		if _, ok := got[name]; ok {
			t.Errorf("%s is both set and cleared", name)
		}
	}
	if !slices.Contains(Cleared(), "REBAR_NO_VERIFY_REPO_ORIGIN") {
		t.Error("REBAR_NO_VERIFY_REPO_ORIGIN, which turns a registry check off, is not cleared")
	}
}

// Without the Feed's key the clients must keep Hex.pm's root keys, never none.
func TestConfigurationWithoutAPublicKeyKeepsTheRootKeysAndTheChecks(t *testing.T) {
	feed := mustURL(t, "https://pkg.packagemaze.com/acme/hex/")
	if got, want := HexConfig(feed, ""), `{'$repos',#{<<"hexpm">> => #{url => <<"https://pkg.packagemaze.com/acme/hex">>,oauth_exchange => false}}}.`+"\n"; got != want {
		t.Errorf("HexConfig = %s\nwant        %s", got, want)
	}
	if got, want := RebarConfig(feed, ""), `#{<<"hexpm">> => #{api_url => <<"https://pkg.packagemaze.com/acme/hex/api">>,repo_verify => true,repo_verify_origin => true}}.`+"\n"; got != want {
		t.Errorf("RebarConfig = %s\nwant          %s", got, want)
	}
}
