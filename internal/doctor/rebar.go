package doctor

import (
	"fmt"
	"strings"

	"github.com/packagemaze/maze-cli/internal/servertext"
)

type rebarConfig struct {
	reading
	feed *Feed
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
	cdnIsFeed := false
	for _, term := range terms {
		tuple, ok := term.(erlangTuple)
		if !ok || len(tuple) != 2 {
			continue
		}
		switch tuple[0] {
		case erlangAtom("rebar_packages_cdn"):
			if raw := asString(tuple[1]); raw != "" {
				if feed := config.hexRepository(domain, hexValue{source: file.path, client: "rebar3", setting: "rebar_packages_cdn", raw: raw, repository: hexDefaultRepoName}, true, true); feed != nil {
					cdnIsFeed = true
					config.useFeed(*feed)
				}
			}
		case erlangAtom("hex"):
			config.readRepositories(file.path, domain, asList(tuple[1]))
		}
	}
	if cdnIsFeed {
		config.routeChecks = nil
	}
	return config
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
			if ignored, _, ok := domain.feedFromURL(url.raw); ok {
				c.routeChecks = append(c.routeChecks, check(
					"registry_route_bypasses_packagemaze",
					StatusFail,
					fmt.Sprintf("%s sets %s to Feed %s, but Rebar3 ignores repo_url on a repository named %s, so its packages do not come from the Feed.", safeSource, url.setting, ignored.Slug(), servertext.Line(name)),
					fmt.Sprintf("Give the repository a name of its own, with repo_url %s/repos/<name>, or set {rebar_packages_cdn, \"%s\"} to replace hexpm. See %s", ignored.HexRepositoryURL(), ignored.HexRepositoryURL(), DocsRebar3Hex),
				).at(safeSource).forFeed(ignored))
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
		if found := c.hexRepository(domain, url, true, true); found != nil {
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
