package doctor

import (
	"fmt"
	"strings"

	"github.com/packagemaze/maze-cli/internal/ci"
	"github.com/packagemaze/maze-cli/internal/endpoint"
	"github.com/packagemaze/maze-cli/internal/servertext"
)

// hexKey names one Hex client setting, whichever way it is written: an
// environment variable, a key of the hex: list in mix.exs, or both.
type hexKey string

const (
	hexTrustedMirror  hexKey = "trusted_mirror_url"
	hexMirror         hexKey = "mirror_url"
	hexAPIURL         hexKey = "api_url"
	hexAPIKey         hexKey = "api_key"
	hexReposKey       hexKey = "repos_key"
	hexUnsafeRegistry hexKey = "unsafe_registry"
	hexNoVerifyOrigin hexKey = "no_verify_repo_origin"
)

const hexDefaultAPIURL = "https://hex.pm/api"

type hexVariable struct {
	key   hexKey
	names []string
}

// hexVariables lists the names Hex 2.8 and Rebar3 3.28 read, the winning name
// first.
var hexVariables = []hexVariable{
	{key: hexTrustedMirror, names: []string{"HEX_TRUSTED_MIRROR_URL", "HEX_TRUSTED_MIRROR"}},
	{key: hexMirror, names: []string{"HEX_MIRROR_URL", "HEX_MIRROR"}},
	{key: hexAPIURL, names: []string{"HEX_API_URL", "HEX_API"}},
	{key: hexAPIKey, names: []string{"HEX_API_KEY"}},
	{key: hexReposKey, names: []string{"HEX_REPOS_KEY"}},
	{key: hexUnsafeRegistry, names: []string{"HEX_UNSAFE_REGISTRY"}},
	{key: hexNoVerifyOrigin, names: []string{"HEX_NO_VERIFY_REPO_ORIGIN"}},
}

// hexClients says which clients read a setting. They differ: only Mix
// exchanges HEX_REPOS_KEY, and each accepts its own spellings of "on".
type hexClients struct {
	mix    bool
	rebar3 bool
}

func (c hexClients) any() bool {
	return c.mix || c.rebar3
}

func (c hexClients) name() string {
	switch {
	case c.mix && !c.rebar3:
		return "mix"
	case c.rebar3 && !c.mix:
		return "rebar3"
	default:
		return "hex"
	}
}

// hexValue is one setting and where it was written. dynamic marks a value that
// is computed (code in mix.exs, a workflow expression), so only its presence
// is known.
type hexValue struct {
	source  string
	client  string
	setting string
	raw     string
	dynamic bool
	// repository is the name the client gives the repository at a URL; empty
	// when it is not known.
	repository string
}

type hexSettings map[hexKey]hexValue

// over returns the settings in effect when s wins over lower key by key, which
// is how Hex applies the environment over mix.exs.
func (s hexSettings) over(lower hexSettings) hexSettings {
	merged := hexSettings{}
	for key, value := range lower {
		merged[key] = value
	}
	for key, value := range s {
		merged[key] = value
	}
	return merged
}

// mirror is the setting that replaces the hexpm repository URL. The trusted
// one always wins, so a plain mirror next to it has no effect.
func (s hexSettings) mirror() (hexValue, bool, bool) {
	if value, ok := s[hexTrustedMirror]; ok {
		return value, true, true
	}
	value, ok := s[hexMirror]
	return value, false, ok
}

// hexVariableSettings reads the Hex variables through lookup. describe turns a
// variable name into the setting a report prints.
func hexVariableSettings(source string, client string, lookup func(string) string, describe func(string) string) hexSettings {
	settings := hexSettings{}
	for _, variable := range hexVariables {
		for _, name := range variable.names {
			raw := strings.TrimSpace(lookup(name))
			if raw == "" {
				continue
			}
			settings[variable.key] = hexValue{source: source, client: client, setting: describe(name), raw: raw, dynamic: hasShellOrWorkflowExpression(raw), repository: hexDefaultRepoName}
			break
		}
	}
	return settings
}

func hasShellOrWorkflowExpression(value string) bool {
	return strings.ContainsAny(value, "$`")
}

// hexSwitchOn mirrors how each client reads a boolean variable: Hex accepts 1,
// true, and TRUE and ignores anything else; Rebar3 accepts only 1 and true.
func hexSwitchOn(raw string, clients hexClients) bool {
	switch raw {
	case "1", "true":
		return true
	case "TRUE":
		return clients.mix || !clients.rebar3
	default:
		return false
	}
}

// hexSettingReading records what one place declares and checks each value on
// its own. mirrorShadowed says a trusted mirror elsewhere already wins over
// this place's plain mirror, so that mirror is not in effect. ready says the
// client is known to have the public key a Feed used as a mirror needs.
func hexSettingReading(domain packageClientDomain, settings hexSettings, clients hexClients, committed bool, mirrorShadowed bool, ready bool) reading {
	var result reading
	if mirror, trusted, ok := settings.mirror(); ok && !mirror.dynamic && (trusted || !mirrorShadowed) {
		result.hexRepository(domain, mirror, trusted && ready, committed)
	}
	if api, ok := settings[hexAPIURL]; ok && !api.dynamic {
		result.hexAPI(domain, api, committed)
	}
	if committed {
		for _, key := range []hexKey{hexAPIKey, hexReposKey} {
			if value, ok := settings[key]; ok && !value.dynamic {
				result.add(hexCredentialCheck(value.source, value.setting, value.raw))
			}
		}
	}
	if value, ok := settings[hexUnsafeRegistry]; ok && hexSwitchOn(value.raw, clients) {
		result.add(hexVerificationCheck(value.source, value.setting, "the client accepts registry data without checking its signature against the repository's public key"))
	}
	if value, ok := settings[hexNoVerifyOrigin]; ok && hexSwitchOn(value.raw, clients) {
		result.add(hexVerificationCheck(value.source, value.setting, "the client accepts registry data signed for a different repository"))
	}
	return result
}

// hexRepository records a Hex repository URL and, when it names a Feed, checks
// that it is exactly the URL the client can append its paths to. ready says
// whether a correct URL is enough to call the setting ready.
func (r *reading) hexRepository(domain packageClientDomain, value hexValue, ready bool, committed bool) *Feed {
	declaration, rest := domain.declaration(value.source, value.client, ProtocolHex, value.setting, value.raw)
	r.declare(declaration)
	if committed {
		r.add(urlCredentialChecks(declaration.Source, declaration.Setting, value.raw, true)...)
	}
	if declaration.Feed == nil {
		return nil
	}
	feed := *declaration.Feed
	signed, ok := hexSignedName(rest)
	expected := strings.TrimSuffix(feed.HexRepositoryURL()+rest, "/")
	switch {
	case !ok:
		r.add(wrongRegistryCheck(declaration, feed.HexRepositoryURL(), "a Hex repository is the Feed URL itself, or that URL followed by /repos/ and the repository name"))
		return declaration.Feed
	case value.repository != "" && value.repository != signed:
		r.add(hexNameCheck(declaration, servertext.Line(value.repository), signed))
	case strings.HasSuffix(rest, "/"):
	case ready:
		r.add(readyCheck(declaration, fmt.Sprintf("%s points %s at Feed %s.", declaration.Source, declaration.Client, feed.Slug())))
	}
	if strings.HasSuffix(rest, "/") {
		r.add(hexTrailingSlashCheck(declaration, expected))
	}
	return declaration.Feed
}

func (r *reading) hexAPI(domain packageClientDomain, value hexValue, committed bool) {
	declaration, rest := domain.declaration(value.source, value.client, ProtocolHex, value.setting, value.raw)
	r.declare(declaration)
	if committed {
		r.add(urlCredentialChecks(declaration.Source, declaration.Setting, value.raw, true)...)
	}
	if declaration.Feed == nil {
		return
	}
	path, isAPI := strings.CutPrefix(rest, "/api")
	if _, ok := hexSignedName(path); !isAPI || !ok {
		r.add(wrongRegistryCheck(declaration, declaration.Feed.HexAPIURL(), "a Feed's Hex API is the Feed URL followed by /api, or by /api/repos/ and the repository name"))
		return
	}
	if strings.HasSuffix(rest, "/") {
		r.add(hexTrailingSlashCheck(declaration, strings.TrimSuffix(declaration.Feed.HexRepositoryURL()+rest, "/")))
	}
}

// hexSignedName is the repository name a Feed signs its registry with at the
// path after the Feed: hexpm at the root, or the name in /repos/<name>. One
// trailing slash is accepted here and reported on its own.
func hexSignedName(rest string) (string, bool) {
	rest = strings.TrimSuffix(rest, "/")
	if rest == "" {
		return hexDefaultRepoName, true
	}
	name, ok := strings.CutPrefix(rest, "/repos/")
	return name, ok && endpoint.ValidFeedSegment(name)
}

// hexNameCheck reports a URL whose registry is signed under another name than
// the client uses, which fails the client's origin check on every package.
func hexNameCheck(declaration Declaration, name string, signed string) Check {
	feed := *declaration.Feed
	fix := fmt.Sprintf("Set %s to %s/repos/%s.", declaration.Setting, feed.HexRepositoryURL(), name)
	if name == hexDefaultRepoName {
		fix = fmt.Sprintf("Set %s to %s.", declaration.Setting, feed.HexRepositoryURL())
	}
	return check(
		"client_config_wrong_registry",
		StatusFail,
		fmt.Sprintf("%s %s is %s, which signs its registry as %s, but the client calls that repository %s, so its origin check refuses every package.", declaration.Source, declaration.Setting, declaration.URL, signed, name),
		fix,
	).at(declaration.Source).forFeed(feed)
}

// hexRouteChecks looks at settings that only make sense together. effective is
// what one client run sees; committedFeed is the Feed the repository's own
// files choose, which an environment mirror can override. exchangeSettled says
// something this reader cannot follow may already set the API URL or turn the
// exchange off. rebarKeyMissing says rebar.config gives hexpm no public key.
func hexRouteChecks(domain packageClientDomain, effective hexSettings, clients hexClients, committedFeed *Feed, exchangeSettled bool, rebarKeyMissing bool) []Check {
	mirror, trusted, ok := effective.mirror()
	if !ok || mirror.dynamic {
		return nil
	}
	source, setting := servertext.Line(mirror.source), servertext.Line(mirror.setting)
	target, _, isFeed := domain.feedFromURL(mirror.raw)
	if !isFeed {
		if shadowed, has := effective[hexMirror]; has && trusted && committedFeed == nil {
			if feed, _, named := domain.feedFromURL(shadowed.raw); named {
				committedFeed = &feed
			}
		}
		if committedFeed == nil {
			return nil
		}
		return []Check{check(
			"registry_route_bypasses_packagemaze",
			StatusFail,
			fmt.Sprintf("%s sets %s to %s, which overrides Feed %s.", source, setting, urlHost(mirror.raw), committedFeed.Slug()),
			fmt.Sprintf("Remove %s, or set it to %s.", setting, committedFeed.HexRepositoryURL()),
		).at(source).forFeed(*committedFeed)}
	}
	if !trusted {
		return []Check{check(
			"client_config_incomplete",
			StatusFail,
			fmt.Sprintf("%s points %s at Feed %s, but Hex clients do not trust that kind of mirror: Mix sends it no Token, so the Feed refuses the request, and Rebar3 stops verifying registry signatures.", source, setting, target.Slug()),
			fmt.Sprintf("Set HEX_TRUSTED_MIRROR_URL (or trusted_mirror_url in mix.exs) to %s instead. See %s", target.HexRepositoryURL(), DocsHexConfig),
		).at(source).forFeed(target)}
	}
	var checks []Check
	if clients.rebar3 && rebarKeyMissing {
		checks = append(checks, rebarMirrorKeyCheck(source, setting, target))
	}
	key, hasKey := effective[hexReposKey]
	if !clients.mix || !hasKey || exchangeSettled {
		return checks
	}
	return append(checks, hexExchangeChecks(domain, effective, key.source, key.setting, target)...)
}

// hexExchangeChecks reports a repository key that Mix would send to a host
// other than PackageMaze: for the hexpm repository it first exchanges the key
// at the Hex API URL, which is hex.pm unless something sets it.
func hexExchangeChecks(domain packageClientDomain, effective hexSettings, source string, setting string, target Feed) []Check {
	api, hasAPI := effective[hexAPIURL]
	if hasAPI && api.dynamic {
		return nil
	}
	exchangeURL := hexDefaultAPIURL
	where := "the Hex API URL is not set"
	if hasAPI {
		if namesFeed(domain, api) {
			return nil
		}
		exchangeURL = api.raw
		where = fmt.Sprintf("%s does not name a Feed's API", servertext.Line(api.setting))
	}
	return []Check{check(
		"client_config_incomplete",
		StatusWarning,
		fmt.Sprintf("Mix exchanges %s for a short-lived token at the Hex API URL before it reads the repository, and %s, so it sends the key for Feed %s to %s.", servertext.Line(setting), where, target.Slug(), urlHost(exchangeURL)),
		fmt.Sprintf("Run mix hex.repo set hexpm --no-oauth-exchange so Mix sends the key only to the Feed. If the exchange is already off in user-level Hex configuration, no change is needed. See %s", DocsHexRepositories),
	).at(servertext.Line(source)).forFeed(target)}
}

func hexTrailingSlashCheck(declaration Declaration, expected string) Check {
	return check(
		"client_config_wrong_registry",
		StatusWarning,
		fmt.Sprintf("%s %s is %s; Hex clients add their own slash, so the trailing one puts a double slash in every request.", declaration.Source, declaration.Setting, declaration.URL),
		fmt.Sprintf("Set %s to %s.", declaration.Setting, expected),
	).at(declaration.Source).forFeed(*declaration.Feed)
}

func hexCredentialCheck(source string, setting string, value string) Check {
	safeSource, safeSetting := servertext.Line(source), servertext.Line(setting)
	if containsLiteralTokenSecret(value) {
		return literalTokenCheck(safeSource, safeSetting)
	}
	return committedCredentialCheck(safeSource, safeSetting)
}

func hexVerificationCheck(source string, setting string, effect string) Check {
	safeSource, safeSetting := servertext.Line(source), servertext.Line(setting)
	return check(
		"registry_verification_disabled",
		StatusWarning,
		fmt.Sprintf("%s turns on %s, so %s.", safeSource, safeSetting, effect),
		fmt.Sprintf("Remove %s and give the client the repository's public key instead. See %s", safeSetting, DocsHexRepositories),
	).at(safeSource)
}

// scanHex reads every Hex source of the project. It adds nothing when no Hex
// file or workflow setting exists, so a HEX_ variable left in someone's shell
// does not show up in the report of an unrelated repository.
func scanHex(p *project, domain packageClientDomain, env ci.LookupEnv) reading {
	files := readHexFiles(p, domain)
	mainProject := files.mainMixSettings()
	rebarKeyMissing := !files.rebarKeyed && !files.rebarUnknown
	workflows := readHexWorkflows(p, domain, mainProject, mirrorFeed(domain, mainProject, files.rebarFeed), rebarKeyMissing)
	if !files.clients.any() && !workflows.used {
		return reading{}
	}
	result := files.reading
	result.hex = true
	clients := files.clients
	if !clients.any() {
		clients = hexClients{mix: true, rebar3: true}
	}

	environment := hexVariableSettings("", clients.name(), func(name string) string { return envValue(env, name) }, func(name string) string { return name })
	for key, value := range environment {
		value.source = environmentSourcePrefix + value.setting
		value.dynamic = false
		environment[key] = value
	}
	_, environmentTrusted := environment[hexTrustedMirror]
	for _, settings := range files.mixProjects {
		result.merge(hexSettingReading(domain, settings, hexClients{mix: true}, true, environmentTrusted, false))
	}
	result.merge(workflows.reading)
	result.merge(hexSettingReading(domain, environment, clients, false, false, !clients.mix && files.rebarKeyed))

	projects := files.mixProjects
	if len(projects) == 0 {
		projects = []hexSettings{nil}
	}
	mixKeyUnknown := workflows.mixKeyUnknown
	for _, settings := range projects {
		effective := environment.over(settings)
		result.add(hexRouteChecks(domain, effective, clients, mirrorFeed(domain, settings, files.rebarFeed), false, rebarKeyMissing && files.clients.rebar3)...)
		mixKeyUnknown = mixKeyUnknown || clients.mix && trustedMirrorNamesFeed(domain, effective)
	}
	if mixKeyUnknown {
		p.notes = append(p.notes, NotChecked{Check: hexKeyCheckName, Reason: "A mirror setting points Mix at a Feed, but Mix verifies hexpm with Hex.pm's own keys, and so rejects a Feed, until user-level Hex configuration holds the Feed's public key. That configuration was not read. To set it: mix hex.repo add hexpm <feed> --fetch-public-key <fingerprint> --auth-key <key> --no-oauth-exchange."})
	}
	if !trustedMirrorNamesFeed(domain, environment) {
		result.add(files.rebarRouteChecks...)
	}
	result.checks = uniqueChecks(result.checks)
	return result
}

// mirrorFeed is the Feed a project's own mirror setting names, or otherwise.
func mirrorFeed(domain packageClientDomain, settings hexSettings, otherwise *Feed) *Feed {
	if mirror, _, ok := settings.mirror(); ok && !mirror.dynamic {
		if feed, _, named := domain.feedFromURL(mirror.raw); named {
			return &feed
		}
	}
	return otherwise
}

func trustedMirrorNamesFeed(domain packageClientDomain, settings hexSettings) bool {
	mirror, trusted, ok := settings.mirror()
	return ok && trusted && !mirror.dynamic && namesFeed(domain, mirror)
}

func namesFeed(domain packageClientDomain, value hexValue) bool {
	_, _, ok := domain.feedFromURL(value.raw)
	return ok
}

func uniqueChecks(checks []Check) []Check {
	seen := map[Check]bool{}
	var result []Check
	for _, item := range checks {
		if !seen[item] {
			seen[item] = true
			result = append(result, item)
		}
	}
	return result
}

// scanHexFilesOnly reads Hex project files in a nested sub-project without
// re-scanning repository workflows.
func scanHexFilesOnly(p *project, domain packageClientDomain, env ci.LookupEnv) reading {
	files := readHexFiles(p, domain)
	if !files.clients.any() {
		return reading{}
	}
	result := files.reading
	result.hex = true
	clients := files.clients
	rebarKeyMissing := !files.rebarKeyed && !files.rebarUnknown
	environment := hexVariableSettings("", clients.name(), func(name string) string { return envValue(env, name) }, func(name string) string { return name })
	for key, value := range environment {
		value.source = environmentSourcePrefix + value.setting
		value.dynamic = false
		environment[key] = value
	}
	_, environmentTrusted := environment[hexTrustedMirror]
	for _, settings := range files.mixProjects {
		result.merge(hexSettingReading(domain, settings, hexClients{mix: true}, true, environmentTrusted, false))
	}
	projects := files.mixProjects
	if len(projects) == 0 {
		projects = []hexSettings{nil}
	}
	mixKeyUnknown := false
	for _, settings := range projects {
		effective := environment.over(settings)
		result.add(hexRouteChecks(domain, effective, clients, mirrorFeed(domain, settings, files.rebarFeed), false, rebarKeyMissing && files.clients.rebar3)...)
		mixKeyUnknown = mixKeyUnknown || clients.mix && trustedMirrorNamesFeed(domain, effective)
	}
	if mixKeyUnknown {
		p.notes = append(p.notes, NotChecked{Check: hexKeyCheckName, Reason: "A mirror setting points Mix at a Feed, but Mix verifies hexpm with Hex.pm's own keys, and so rejects a Feed, until user-level Hex configuration holds the Feed's public key. That configuration was not read. To set it: mix hex.repo add hexpm <feed> --fetch-public-key <fingerprint> --auth-key <key> --no-oauth-exchange."})
	}
	if !trustedMirrorNamesFeed(domain, environment) {
		result.add(files.rebarRouteChecks...)
	}
	result.checks = uniqueChecks(result.checks)
	return result
}
