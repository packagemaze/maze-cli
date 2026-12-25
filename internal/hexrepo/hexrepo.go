// Package hexrepo describes a PackageMaze Feed to Hex-protocol package
// clients: Hex (Mix) 2.8.0 or later and Rebar3 3.28.1 or later. It is what
// maze auth exec and maze auth docker-bundle share, so both configure the
// clients the same way.
//
// The Feed takes the place of the clients' default repository, hexpm. Two
// facts about the clients shape the configuration:
//
//   - They verify hexpm with Hex.pm's own root keys. A Feed signs its registry
//     with its own RSA key, so each client needs that public key in a file, in
//     place of the root keys; no environment variable carries it. The Token
//     has environment variables, so no file holds it.
//   - Rebar3 does not read HEX_HOME. It reads the same HEX_* variables for the
//     repository URL and the Token, and its own hex.config for the public key.
package hexrepo

import (
	"fmt"
	"net/url"
	"strings"
)

// repositoryName is the clients' default repository, which the Feed replaces.
const repositoryName = "hexpm"

const (
	// HexConfigFile is where Hex reads its configuration, under HEX_HOME.
	HexConfigFile = "hex.config"
	// RebarConfigFile is where Rebar3 reads repository settings, under
	// REBAR_GLOBAL_CONFIG_DIR.
	RebarConfigFile = ".config/rebar3/hex.config"
)

const (
	HexHomeEnv     = "HEX_HOME"
	RebarConfigEnv = "REBAR_GLOBAL_CONFIG_DIR"
	// RebarCacheEnv moves Rebar3's cache, which is keyed by repository name:
	// a shared one would mix the Feed's hexpm packages with Hex.pm's.
	RebarCacheEnv = "REBAR_CACHE_DIR"
)

// Var is one environment variable.
type Var struct {
	Name  string
	Value string
}

// Variables point both clients at the Feed. HEX_TRUSTED_MIRROR_URL replaces
// the repository URL and keeps the Token and signature checks, where
// HEX_MIRROR drops the Token and, in Rebar3, the checks too. HEX_REPOS_KEY is
// the Token for the repository and HEX_API_KEY for its HTTP API. HEX_CDN is for
// an older Rebar3, such as 3.27.0, which reads none of the others: it then asks
// the Feed and is refused, where it would install from Hex.pm. The last three
// keep Hex's registry checks and its check of the server's certificate on: a
// value here wins over the project's mix.exs, where a missing one would not.
func Variables(feedURL *url.URL, token string) []Var {
	repository := repositoryURL(feedURL)
	return []Var{
		{Name: "HEX_TRUSTED_MIRROR_URL", Value: repository},
		{Name: "HEX_CDN", Value: repository},
		{Name: "HEX_REPOS_KEY", Value: token},
		{Name: "HEX_API_URL", Value: repository + "/api"},
		{Name: "HEX_API_KEY", Value: token},
		{Name: "HEX_UNSAFE_REGISTRY", Value: "0"},
		{Name: "HEX_NO_VERIFY_REPO_ORIGIN", Value: "0"},
		{Name: "HEX_UNSAFE_HTTPS", Value: "0"},
	}
}

// Cleared lists inherited variables to remove: Rebar3's own switch for the
// registry origin check, and a Hex.pm one-time password, which the clients
// would send to the Feed.
func Cleared() []string {
	return []string{"REBAR_NO_VERIFY_REPO_ORIGIN", "HEX_OTP"}
}

// HexConfig is Hex's configuration file: one Erlang term per setting. A
// public_key of its own makes Hex drop Hex.pm's root keys for the repository.
// Without oauth_exchange => false, Hex would trade the Token for an OAuth
// token at the API before every install. Without a publicKey, Hex keeps
// Hex.pm's root keys and refuses the Feed's packages.
func HexConfig(feedURL *url.URL, publicKey string) string {
	key := ""
	if publicKey != "" {
		key = "public_key => " + erlangBinary(publicKey) + ","
	}
	return fmt.Sprintf("{'$repos',#{%s => #{url => %s,%soauth_exchange => false}}}.\n",
		erlangBinary(repositoryName), erlangBinary(repositoryURL(feedURL)), key)
}

// RebarConfig is Rebar3's repository settings file: one map. Rebar3 ignores
// repo_public_key while the repository has root keys, so they are unset. The
// file wins over the project's rebar.config, so it also keeps the registry
// checks on. Without a publicKey the root keys stay, so Rebar3 refuses the
// Feed's packages. api_url is for a Rebar3 that does not read HEX_API_URL.
func RebarConfig(feedURL *url.URL, publicKey string) string {
	key := ""
	if publicKey != "" {
		key = "repo_public_key => " + erlangBinary(publicKey) + ",repo_root_keys => undefined,"
	}
	return fmt.Sprintf("#{%s => #{api_url => %s,%srepo_verify => true,repo_verify_origin => true}}.\n",
		erlangBinary(repositoryName), erlangBinary(repositoryURL(feedURL)+"/api"), key)
}

func repositoryURL(feedURL *url.URL) string {
	return strings.TrimRight(feedURL.String(), "/")
}

// erlangBinary writes value as an Erlang binary holding exactly its bytes.
// Everything but plain printable ASCII is escaped, so the file reads the same
// under any encoding and no value can end the literal.
func erlangBinary(value string) string {
	var out strings.Builder
	out.WriteString(`<<"`)
	for index := 0; index < len(value); index++ {
		switch char := value[index]; {
		case char == '"' || char == '\\':
			out.WriteByte('\\')
			out.WriteByte(char)
		case char == '\n':
			out.WriteString(`\n`)
		case char < ' ' || char > '~':
			fmt.Fprintf(&out, `\x{%x}`, char)
		default:
			out.WriteByte(char)
		}
	}
	out.WriteString(`">>`)
	return out.String()
}
