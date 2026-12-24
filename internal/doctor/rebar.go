package doctor

import (
	"fmt"
	"strings"

	"github.com/packagemaze/maze-cli/internal/servertext"
)

type rebarConfig struct {
	reading
	feed *Feed
	// hexpmKeyed says hexpm has a public key that Rebar3 uses.
	hexpmKeyed bool
	// routeChecks hold only while no trusted mirror sends hexpm to a Feed.
	routeChecks []Check
	dynamic     []string
}

// readRebarConfig reads the repositories in rebar.config. Rebar3 tries them in
// order and adds hexpm at the end unless the list is marked replace.
func readRebarConfig(file projectFile, domain packageClientDomain) rebarConfig {
	var config rebarConfig
	safePath := servertext.Line(file.path)
	terms, err := parseErlangTerms(file.content)
	if err != nil {
		config.dynamic = append(config.dynamic, fmt.Sprintf("%s could not be read as Erlang terms, so its Hex settings were not determined.", safePath))
		return config
	}
	cdn := ""
	for _, term := range terms {
		tuple, ok := term.(erlangTuple)
		if !ok || len(tuple) != 2 {
			continue
		}
		switch tuple[0] {
		case erlangAtom("rebar_packages_cdn"):
			cdn = asString(tuple[1])
		case erlangAtom("hex"):
			config.readRepositories(file.path, domain, asList(tuple[1]))
		}
	}
	if cdn == "" {
		return config
	}
	const setting = "rebar_packages_cdn"
	feed := config.hexRepository(domain, hexValue{source: file.path, client: "rebar3", setting: setting, raw: cdn, repository: hexDefaultRepoName}, config.hexpmKeyed, true)
	if feed != nil {
		config.useFeed(*feed)
		config.routeChecks = nil
		if !config.hexpmKeyed {
			config.add(rebarMirrorKeyCheck(safePath, setting, *feed))
		}
	}
	return config
}

// rebarHasUsableKey says a repository is verified with its own public key.
// Rebar3 reads repo_public_key only when the repository has no root keys, and
// the default hexpm brings Hex.pm's root keys unless the list replaces it or
// the entry clears them.
func rebarHasUsableKey(repository map[string]any, inheritsRootKeys bool) bool {
	rootKeys, set := repository["repo_root_keys"]
	cleared := rootKeys == erlangAtom("undefined")
	return asString(repository["repo_public_key"]) != "" && (cleared || !set && !inheritsRootKeys)
}

// rebarMirrorKeyCheck reports a Feed that stands in for hexpm while Rebar3
// would still verify it with Hex.pm's keys.
func rebarMirrorKeyCheck(source string, setting string, feed Feed) Check {
	return check(
		"client_config_incomplete",
		StatusWarning,
		fmt.Sprintf("%s points %s at Feed %s, but rebar.config gives hexpm no public key of the Feed that Rebar3 would use, so Rebar3 checks it against Hex.pm's keys and rejects its registry unless user-level configuration holds the Feed's key.", source, setting, feed.Slug()),
		fmt.Sprintf("Add {hex, [{repos, replace, [#{name => <<\"hexpm\">>, repo_public_key => <<\"...\">>}]}]} with the Feed's public key to rebar.config. Without replace, Rebar3 keeps Hex.pm's keys. See %s", DocsRebar3Hex),
	).at(source).forFeed(feed)
}

// rebarIgnoredURLCheck reports a URL written for hexpm, which Rebar3 sets
// itself.
func rebarIgnoredURLCheck(declaration Declaration, name string) Check {
	feed := *declaration.Feed
	return check(
		"registry_route_bypasses_packagemaze",
		StatusFail,
		fmt.Sprintf("%s sets %s to Feed %s, but Rebar3 ignores the URL of a repository named %s, so its packages do not come from the Feed.", declaration.Source, declaration.Setting, feed.Slug(), servertext.Line(name)),
		fmt.Sprintf("Give the repository a name of its own, with repo_url %s/repos/<name> and the Feed's repo_public_key. See %s", feed.HexRepositoryURL(), DocsRebar3Hex),
	).at(declaration.Source).forFeed(feed)
}

func (c *rebarConfig) useFeed(feed Feed) {
	if c.feed == nil {
		c.feed = &feed
	}
}

func (c *rebarConfig) readRepositories(source string, domain packageClientDomain, settings []any) {
	var repositories []map[string]any
	// Only the first repos entry can replace the default list.
	replace, first := false, true
	for _, setting := range settings {
		tuple, ok := setting.(erlangTuple)
		if !ok || len(tuple) < 2 || tuple[0] != erlangAtom("repos") {
			continue
		}
		replaces := len(tuple) == 3 && tuple[1] == erlangAtom("replace")
		if first {
			replace = replaces
		}
		if first || !replace {
			for _, repository := range asList(tuple[len(tuple)-1]) {
				if settings := asMap(repository); settings != nil {
					repositories = append(repositories, settings)
				}
			}
		}
		first = false
	}
	safeSource := servertext.Line(source)
	var feed *Feed
	var others []string
	keepsHexpm := !replace
	for _, repository := range repositories {
		name := asString(repository["name"])
		label := "hex.repos[" + servertext.Line(name) + "]"
		value := func(key string) hexValue {
			return hexValue{source: source, client: "rebar3", setting: label + "." + key, raw: asString(repository[key])}
		}
		for _, key := range []string{"repo_key", "auth_key", "api_key"} {
			if credential := value(key); credential.raw != "" {
				c.add(hexCredentialCheck(source, credential.setting, credential.raw))
			}
		}
		if repository["repo_verify"] == erlangAtom("false") {
			c.add(hexVerificationCheck(source, label+".repo_verify = false", "Rebar3 accepts registry data without checking its signature against the repository's public key"))
		}
		if repository["repo_verify_origin"] == erlangAtom("false") {
			c.add(hexVerificationCheck(source, label+".repo_verify_origin = false", "Rebar3 accepts registry data signed for a different repository"))
		}
		if api := value("api_url"); api.raw != "" {
			c.hexAPI(domain, api, true)
		}
		url := value("repo_url")
		// Rebar3 sets the URL of hexpm and its organizations itself and drops
		// the one written here.
		if parent, _, _ := strings.Cut(name, ":"); parent == hexDefaultRepoName {
			keepsHexpm = true
			if name == hexDefaultRepoName && rebarHasUsableKey(repository, !replace) {
				c.hexpmKeyed = true
			}
			if url.raw != "" {
				declaration, _ := domain.declaration(source, url.client, ProtocolHex, url.setting, url.raw)
				c.declare(declaration)
				if declaration.Feed != nil {
					c.routeChecks = append(c.routeChecks, rebarIgnoredURLCheck(declaration, name))
				}
			}
			continue
		}
		if url.raw == "" {
			continue
		}
		// An organization (parent:name) adds its own path to the URL.
		if !strings.Contains(name, ":") {
			url.repository = name
		}
		keyed := rebarHasUsableKey(repository, false)
		if found := c.hexRepository(domain, url, keyed, true); found != nil {
			if !keyed && repository["repo_verify"] != erlangAtom("false") {
				c.add(check(
					"client_config_incomplete",
					StatusWarning,
					fmt.Sprintf("%s gives %s no public key that Rebar3 would use, so Rebar3 cannot verify Feed %s unless user-level configuration holds the key.", safeSource, label, found.Slug()),
					fmt.Sprintf("Set repo_public_key to the Feed's public key and leave repo_root_keys out. See %s", DocsRebar3Hex),
				).at(safeSource).forFeed(*found))
			}
			if feed == nil {
				feed = found
			}
			c.useFeed(*found)
		} else {
			others = append(others, servertext.Line(name))
		}
	}
	if feed == nil {
		return
	}
	for _, other := range others {
		c.add(check(
			"registry_route_bypasses_packagemaze",
			StatusWarning,
			fmt.Sprintf("%s keeps repository %s beside Feed %s, so Rebar3 can take a package from either.", safeSource, other, feed.Slug()),
			"Remove that repository if every package should come through PackageMaze.",
		).at(safeSource).forFeed(*feed))
	}
	if keepsHexpm {
		c.routeChecks = append(c.routeChecks, check(
			"registry_route_bypasses_packagemaze",
			StatusWarning,
			fmt.Sprintf("%s keeps the default hexpm repository beside Feed %s, so Rebar3 can take a package from hex.pm, and it sends HEX_REPOS_KEY to both when that is set.", safeSource, feed.Slug()),
			fmt.Sprintf("Write the list as {repos, replace, [...]} with only the Feed in it. See %s", DocsRebar3Hex),
		).at(safeSource).forFeed(*feed))
	}
}
