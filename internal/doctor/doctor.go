package doctor

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/packagemaze/maze-cli/internal/ci"
	"github.com/packagemaze/maze-cli/internal/endpoint"
	"github.com/packagemaze/maze-cli/internal/keystore"
	"github.com/packagemaze/maze-cli/internal/servertext"
	"github.com/packagemaze/maze-cli/internal/tokensource"
)

const (
	maxProbedFeeds          = 4
	maxListedCommittedFeeds = 8
	maxCIFeedMismatchChecks = 32
)

var ErrChecksFailed = errors.New("maze doctor found failing checks")

type Config struct {
	AllowInsecureLocalhost bool
	Dir                    string
	Feed                   string
	Format                 string
	JSONAlias              bool
	Offline                bool
	PackageClientURL       string
	Profile                string
	Timeout                time.Duration
	TokenEnv               string
}

type Dependencies struct {
	ConfigDir   func() (string, error)
	Env         ci.LookupEnv
	HTTPClient  *http.Client
	Now         func() time.Time
	Prober      Prober
	SecretStore keystore.Store
}

// ResolvedConfig carries the Tokens for redaction only; they are never written
// to a report.
type ResolvedConfig struct {
	Config
	Domain      packageClientDomain
	FormatValue Format
	TargetFeed  *Feed
	Tokens      []string
}

func Resolve(config Config, deps Dependencies) (ResolvedConfig, error) {
	env := deps.Env
	if env == nil {
		env = ci.DefaultLookupEnv
	}
	config.Dir = firstNonEmpty(config.Dir, ".")
	config.TokenEnv = firstNonEmpty(config.TokenEnv, endpoint.DefaultTokenEnv)
	config.PackageClientURL = endpoint.ResolvePackageClientURL(config.PackageClientURL, env)
	if config.Timeout == 0 {
		config.Timeout = 15 * time.Second
	}
	if config.Timeout < 0 {
		return ResolvedConfig{}, fmt.Errorf("--timeout must be positive")
	}
	if config.JSONAlias {
		if strings.TrimSpace(config.Format) != "" && strings.TrimSpace(config.Format) != string(FormatMarkdown) {
			return ResolvedConfig{}, fmt.Errorf("--json cannot be combined with --format")
		}
		config.Format = string(FormatJSON)
	}
	format, err := ParseFormat(config.Format)
	if err != nil {
		return ResolvedConfig{}, err
	}
	domain, err := newPackageClientDomain(config.PackageClientURL, config.AllowInsecureLocalhost)
	if err != nil {
		return ResolvedConfig{}, err
	}
	resolved := ResolvedConfig{Config: config, Domain: domain, FormatValue: format}
	if strings.TrimSpace(config.Feed) != "" {
		feed, ok := domain.feedFromSlug(config.Feed)
		if !ok {
			return ResolvedConfig{}, fmt.Errorf("--feed must be in org/feed form")
		}
		resolved.TargetFeed = &feed
	}
	return resolved, nil
}

// FailureError is the non-zero exit for a report with failing checks; the
// report itself has already been written to stdout.
func (r Report) FailureError() error {
	if !r.Failed() {
		return nil
	}
	return fmt.Errorf("%w: %s, see the report", ErrChecksFailed, plural(countStatus(r.Checks, StatusFail), "check failed", "checks failed"))
}

// Run reads the repository, applies the secretless checks, and, when a Token is
// available, makes one read-only request per configured Feed to prove the
// Token against it. It writes nothing and contacts only the Package Client
// Domain.
func Run(ctx context.Context, config Config, deps Dependencies) (Report, ResolvedConfig, error) {
	if deps.Env == nil {
		deps.Env = ci.DefaultLookupEnv
	}
	resolved, err := Resolve(config, deps)
	if err != nil {
		return Report{}, ResolvedConfig{}, err
	}
	project, err := discoverProject(resolved.Dir)
	if err != nil {
		return Report{}, resolved, fmt.Errorf("maze doctor cannot read %s: %w", resolved.Dir, err)
	}
	defer project.close()
	scan := scanProject(project, resolved.Domain, deps.Env)

	feeds := collectFeeds(scan.declarations)
	if resolved.TargetFeed != nil {
		feeds = selectFeed(feeds, *resolved.TargetFeed)
	}
	checks := scan.checks
	checks = append(checks, crossChecks(feeds, scan)...)
	results := lookUpTokens(resolved, feeds, deps)
	resolved.Tokens = tokenValues(results)
	token := readTokenStatus(deps.Env, resolved.TokenEnv, results, feeds, scan.nugetFeedSources)
	checks = append(checks, tokenChecks(token, results, feeds)...)

	notChecked := project.notes
	for _, skipped := range project.skipped {
		notChecked = append(notChecked, NotChecked{Check: "unreadable_file", Reason: fmt.Sprintf("%s is not a regular file under %d bytes and was not read.", servertext.Line(skipped), maxConfigFileBytes)})
	}
	switch {
	case len(feeds) == 0:
	case resolved.Offline:
		notChecked = append(notChecked, NotChecked{Check: "live_token_check", Reason: "--offline was set, so the Token was not tested against the Feed."})
	case len(resolved.Tokens) == 0:
		notChecked = append(notChecked, NotChecked{Check: "live_token_check", Reason: noTokenReason(token, results)})
	default:
		prober := deps.Prober
		if prober == nil {
			httpClient := deps.HTTPClient
			if httpClient == nil {
				httpClient = &http.Client{Timeout: resolved.Timeout}
			}
			prober = NewHTTPProber(httpClient, resolved.AllowInsecureLocalhost)
		}
		probed, notes := probeFeeds(ctx, prober, feeds, tokensByOrganization(results), otherDomainOrganizations(results), resolved.TargetFeed != nil)
		checks = append(checks, probed...)
		notChecked = append(notChecked, notes...)
	}
	if len(feeds) > 0 {
		notChecked = append(notChecked, standardNotChecked()...)
	}
	sortChecks(checks)

	report := Report{
		Directory:     project.dir,
		Status:        overallStatus(checks),
		Feeds:         feeds,
		Configuration: scan.declarations,
		Token:         token,
		Checks:        checks,
		NotChecked:    notChecked,
		Docs:          []string{DocsFixAFailingInstall, DocsAgentQuickstart},
		projectRead:   scan.hex || scan.nuget || scan.maven || scan.gradle,
	}
	if len(feeds) == 0 && report.Status != StatusFail {
		report.Status = StatusNotSetUp
	}
	report.NextStep = nextStep(report.Status)
	if report.Status != StatusFail && slices.ContainsFunc(notChecked, func(note NotChecked) bool { return note.Check == hexKeyCheckName }) {
		report.NextStep = "No check failed, but whether Mix has the Feed's public key was not determined, and installs fail without it. Compare the output of mix hex.repo show hexpm --public-key with the Feed's key, then review any warnings."
	}
	return report, resolved, nil
}

type projectScan struct {
	reading
	pnpmDescriptors     map[string]pnpmRegistryDescriptor
	pnpmInUse           bool
	pnpmWorkspaceSource string
}

// scanProject is the composition root for the readers: it decides which files
// are read and in which order, and nothing else does.
func scanProject(project *project, domain packageClientDomain, env ci.LookupEnv) *projectScan {
	scan := &projectScan{pnpmWorkspaceSource: "pnpm-workspace.yaml"}
	if file, ok := project.nearest("package.json"); ok {
		result, usesPnpm := readPackageJSON(file, domain)
		scan.merge(result)
		scan.pnpmInUse = usesPnpm
	}
	if file, ok := project.nearest("pnpm-workspace.yaml"); ok {
		result, descriptors := readPnpmWorkspace(file, domain)
		scan.merge(result)
		scan.pnpmDescriptors = descriptors
		scan.pnpmWorkspaceSource = file.path
		scan.pnpmInUse = true
	}
	scan.pnpmInUse = scan.pnpmInUse || project.exists("pnpm-lock.yaml")
	if file, ok := project.nearest(".npmrc"); ok {
		scan.merge(readNpmrc(file, domain, scan.pnpmInUse))
	}
	if file, ok := project.nearest(".yarnrc.yml"); ok {
		scan.merge(readYarnrc(file, domain))
	}
	if file, ok := project.nearest("bunfig.toml"); ok {
		scan.merge(readBunfig(file, domain))
	}
	for _, file := range project.nearestMatching(isRequirementsFile) {
		scan.merge(readRequirements(file, domain))
	}
	for _, name := range []string{"pip.conf", "pip.ini"} {
		if file, ok := project.nearest(name); ok {
			scan.merge(readPipConf(file, domain))
		}
	}
	if file, ok := project.nearest("pyproject.toml"); ok {
		scan.merge(readPyproject(file, domain))
	}
	if file, ok := project.nearest("uv.toml"); ok {
		scan.merge(readUvToml(file, domain))
	}
	if file, ok := project.nearest("Pipfile"); ok {
		scan.merge(readPipfile(file, domain))
	}
	scan.merge(readWorkflows(project, domain))
	scan.merge(readEnvironment(env, domain))
	scan.merge(scanHex(project, domain, env))
	scan.merge(scanNuGet(project, domain))
	scan.merge(scanMaven(project, domain, env))
	scan.merge(scanGradle(project, domain))
	scanNestedProjects(project, scan, domain, env)
	settleSetupMazeProtocols(scan.declarations)
	scan.declarations = uniqueDeclarations(scan.declarations)
	scan.checks = uniqueChecks(scan.checks)
	return scan
}

func scanNestedProjects(project *project, scan *projectScan, domain packageClientDomain, env ci.LookupEnv) {
	configsRead := 0
	hitLimit := false
	consume := func() bool {
		if configsRead >= maxNestedConfigs {
			hitLimit = true
			return false
		}
		configsRead++
		return true
	}
	readUnread := func(dir string, name string) (projectFile, bool) {
		filePath := path.Join(dir, name)
		if project.wasRead(filePath) {
			return projectFile{}, false
		}
		file, outcome := project.read(filePath)
		return file, outcome == readOK
	}

	for _, subDir := range project.nestedDirs() {
		if hitLimit {
			break
		}
		entries, err := fs.ReadDir(project.fsys, subDir)
		if err != nil {
			continue
		}
		files := map[string]bool{}
		var reqNames []string
		var nugetName string
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			name := entry.Name()
			files[name] = true
			if isRequirementsFile(name) {
				reqNames = append(reqNames, name)
			}
			if nugetName == "" && strings.EqualFold(name, nugetConfigNames[0]) {
				nugetName = name
			}
		}

		subPnpmInUse := files["pnpm-lock.yaml"]
		if files["package.json"] && !project.wasRead(path.Join(subDir, "package.json")) {
			if file, ok := readUnread(subDir, "package.json"); ok {
				result, usesPnpm := readPackageJSON(file, domain)
				scan.merge(result)
				subPnpmInUse = subPnpmInUse || usesPnpm
			}
		}
		if files["pnpm-workspace.yaml"] && !project.wasRead(path.Join(subDir, "pnpm-workspace.yaml")) {
			if !consume() {
				break
			}
			if file, ok := readUnread(subDir, "pnpm-workspace.yaml"); ok {
				result, descriptors := readPnpmWorkspace(file, domain)
				scan.merge(result)
				if scan.pnpmDescriptors == nil {
					scan.pnpmDescriptors = map[string]pnpmRegistryDescriptor{}
				}
				for slug, descriptor := range descriptors {
					if _, exists := scan.pnpmDescriptors[slug]; !exists {
						scan.pnpmDescriptors[slug] = descriptor
					}
				}
				if !scan.pnpmInUse {
					scan.pnpmWorkspaceSource = file.path
					scan.pnpmInUse = true
				}
				subPnpmInUse = true
			}
		}
		if files[".npmrc"] && !project.wasRead(path.Join(subDir, ".npmrc")) {
			if !consume() {
				break
			}
			if file, ok := readUnread(subDir, ".npmrc"); ok {
				inheritsPnpm := scan.pnpmInUse && !files["package-lock.json"] && !files["yarn.lock"] && !files["bun.lock"] && !files["bun.lockb"]
				scan.merge(readNpmrc(file, domain, subPnpmInUse || inheritsPnpm))
			}
		}
		if files[".yarnrc.yml"] && !project.wasRead(path.Join(subDir, ".yarnrc.yml")) {
			if !consume() {
				break
			}
			if file, ok := readUnread(subDir, ".yarnrc.yml"); ok {
				scan.merge(readYarnrc(file, domain))
			}
		}
		if files["bunfig.toml"] && !project.wasRead(path.Join(subDir, "bunfig.toml")) {
			if !consume() {
				break
			}
			if file, ok := readUnread(subDir, "bunfig.toml"); ok {
				scan.merge(readBunfig(file, domain))
			}
		}
		for _, name := range reqNames {
			if project.wasRead(path.Join(subDir, name)) {
				continue
			}
			if !consume() {
				break
			}
			if file, ok := readUnread(subDir, name); ok {
				scan.merge(readRequirements(file, domain))
			}
		}
		if hitLimit {
			break
		}
		for _, name := range []string{"pip.conf", "pip.ini"} {
			if files[name] && !project.wasRead(path.Join(subDir, name)) {
				if !consume() {
					break
				}
				if file, ok := readUnread(subDir, name); ok {
					scan.merge(readPipConf(file, domain))
				}
			}
		}
		if hitLimit {
			break
		}
		if files["pyproject.toml"] && !project.wasRead(path.Join(subDir, "pyproject.toml")) {
			if !consume() {
				break
			}
			if file, ok := readUnread(subDir, "pyproject.toml"); ok {
				scan.merge(readPyproject(file, domain))
			}
		}
		if files["uv.toml"] && !project.wasRead(path.Join(subDir, "uv.toml")) {
			if !consume() {
				break
			}
			if file, ok := readUnread(subDir, "uv.toml"); ok {
				scan.merge(readUvToml(file, domain))
			}
		}
		if files["Pipfile"] && !project.wasRead(path.Join(subDir, "Pipfile")) {
			if !consume() {
				break
			}
			if file, ok := readUnread(subDir, "Pipfile"); ok {
				scan.merge(readPipfile(file, domain))
			}
		}
		if nugetName != "" && !project.wasRead(path.Join(subDir, nugetName)) {
			if !consume() {
				break
			}
			sub := project.atSubdir(subDir)
			scan.merge(scanNuGet(sub, domain))
			project.mergeMetadata(sub)
		}
		hasUnreadMaven := (files["pom.xml"] && !project.wasRead(path.Join(subDir, "pom.xml"))) ||
			(files["settings.xml"] && !project.wasRead(path.Join(subDir, "settings.xml"))) ||
			(project.existsIn(subDir, ".mvn/settings.xml") && !project.wasRead(path.Join(subDir, ".mvn/settings.xml")))
		if hasUnreadMaven {
			if !consume() {
				break
			}
			sub := project.atSubdir(subDir)
			scan.merge(scanMaven(sub, domain, env))
			project.mergeMetadata(sub)
		}
		hasUnreadGradle := false
		for _, name := range []string{"settings.gradle", "settings.gradle.kts", "build.gradle", "build.gradle.kts"} {
			if files[name] && !project.wasRead(path.Join(subDir, name)) {
				hasUnreadGradle = true
				break
			}
		}
		if hasUnreadGradle {
			if !consume() {
				break
			}
			sub := project.atSubdir(subDir)
			scan.merge(scanGradle(sub, domain))
			project.mergeMetadata(sub)
		}
		hasUnreadHex := (files["mix.exs"] && !project.wasRead(path.Join(subDir, "mix.exs"))) ||
			(files["rebar.config"] && !project.wasRead(path.Join(subDir, "rebar.config")))
		if hasUnreadHex {
			if !consume() {
				break
			}
			sub := project.atSubdir(subDir)
			scan.merge(scanHexFilesOnly(sub, domain, env))
			project.mergeMetadata(sub)
		}
	}
	if hitLimit {
		project.addNote(NotChecked{
			Check:  "nested_project_scan",
			Reason: fmt.Sprintf("Stopped scanning nested project files after %d config files; pass --dir to diagnose a specific sub-project.", maxNestedConfigs),
		})
	}
}

func uniqueDeclarations(declarations []Declaration) []Declaration {
	type key struct {
		source   string
		client   string
		protocol ArtifactProtocol
		setting  string
		url      string
		feedSlug string
	}
	seen := map[key]bool{}
	result := make([]Declaration, 0, len(declarations))
	for _, declaration := range declarations {
		slug := ""
		if declaration.Feed != nil {
			slug = declaration.Feed.Slug()
		}
		k := key{
			source:   declaration.Source,
			client:   declaration.Client,
			protocol: declaration.Protocol,
			setting:  declaration.Setting,
			url:      declaration.URL,
			feedSlug: slug,
		}
		if seen[k] {
			continue
		}
		seen[k] = true
		result = append(result, declaration)
	}
	return result
}

func collectFeeds(declarations []Declaration) []FeedReport {
	var feeds []FeedReport
	index := map[string]int{}
	for _, declaration := range declarations {
		if declaration.Feed == nil {
			continue
		}
		slug := declaration.Feed.Slug()
		position, seen := index[slug]
		if !seen {
			position = len(feeds)
			index[slug] = position
			feeds = append(feeds, FeedReport{Feed: *declaration.Feed})
		}
		if feeds[position].Protocol == ProtocolUnknown {
			feeds[position].Protocol = declaration.Protocol
		}
		if !slices.Contains(feeds[position].Sources, declaration.Source) {
			feeds[position].Sources = append(feeds[position].Sources, declaration.Source)
		}
	}
	return feeds
}

func selectFeed(feeds []FeedReport, target Feed) []FeedReport {
	for _, feed := range feeds {
		if strings.EqualFold(feed.Slug(), target.Slug()) {
			return []FeedReport{feed}
		}
	}
	return []FeedReport{{Feed: target, Protocol: ProtocolUnknown, Sources: []string{"--feed"}}}
}

func crossChecks(feeds []FeedReport, scan *projectScan) []Check {
	var checks []Check
	byProtocol := map[ArtifactProtocol][]FeedReport{}
	for _, feed := range feeds {
		byProtocol[feed.Protocol] = append(byProtocol[feed.Protocol], feed)
	}
	for _, protocol := range []ArtifactProtocol{ProtocolNpm, ProtocolPyPI, ProtocolHex, ProtocolNuGet, ProtocolMaven} {
		group := byProtocol[protocol]
		if len(group) < 2 {
			continue
		}
		names := make([]string, 0, len(group))
		for _, feed := range group {
			names = append(names, fmt.Sprintf("%s (%s)", feed.Slug(), strings.Join(feed.Sources, ", ")))
		}
		checks = append(checks, check(
			"multiple_feeds_configured",
			StatusWarning,
			fmt.Sprintf("%d %s Feeds are configured: %s.", len(group), protocolLabel(protocol), strings.Join(names, ", ")),
			"Point every client at one Feed per Artifact Protocol, or pass --feed to diagnose one of them.",
		))
	}
	committedNpm := map[string]bool{}
	committedAny := map[string]bool{}
	committedByProtocol := map[ArtifactProtocol]map[string]bool{}
	for _, declaration := range scan.declarations {
		if !declaration.committed() {
			continue
		}
		slug := declaration.Feed.Slug()
		committedAny[slug] = true
		if declaration.Protocol != ProtocolUnknown {
			if committedByProtocol[declaration.Protocol] == nil {
				committedByProtocol[declaration.Protocol] = map[string]bool{}
			}
			committedByProtocol[declaration.Protocol][slug] = true
		}
		if declaration.Protocol == ProtocolNpm && declaration.Client != "pnpm" {
			committedNpm[slug] = true
		}
	}
	checks = append(checks, protocolConflictChecks(scan.declarations)...)
	checks = append(checks, ciFeedChecksWithProtocols(scan.declarations, committedAny, committedByProtocol)...)
	if scan.pnpmInUse {
		for _, feed := range feeds {
			if feed.Protocol == ProtocolNpm && committedNpm[feed.Slug()] {
				checks = append(checks, pnpmDescriptorCheck(scan.pnpmWorkspaceSource, feed.Feed, scan.pnpmDescriptors))
			}
		}
	}
	return checks
}

func protocolConflictChecks(declarations []Declaration) []Check {
	sources := map[string]map[ArtifactProtocol][]string{}
	for _, declaration := range declarations {
		if declaration.Feed == nil || declaration.Protocol == ProtocolUnknown {
			continue
		}
		slug := declaration.Feed.Slug()
		if sources[slug] == nil {
			sources[slug] = map[ArtifactProtocol][]string{}
		}
		if !slices.Contains(sources[slug][declaration.Protocol], declaration.Source) {
			sources[slug][declaration.Protocol] = append(sources[slug][declaration.Protocol], declaration.Source)
		}
	}
	var checks []Check
	for _, slug := range sortedKeys(sources) {
		byProtocol := sources[slug]
		if maven, others := byProtocol[ProtocolMaven], slices.Concat(byProtocol[ProtocolNpm], byProtocol[ProtocolPyPI], byProtocol[ProtocolHex], byProtocol[ProtocolNuGet]); len(maven) > 0 && len(others) > 0 {
			checks = append(checks, Check{
				Code:        "feed_protocol_conflict",
				Status:      StatusWarning,
				Summary:     fmt.Sprintf("Maven and Gradle (%s) and clients of another Artifact Protocol (%s) both point at Feed %s, but a Feed serves one Artifact Protocol.", strings.Join(maven, ", "), strings.Join(others, ", "), slug),
				Remediation: "Give each Artifact Protocol its own Feed and point each client at the matching one.",
				Feed:        slug,
			})
		}
		if nuget, others := byProtocol[ProtocolNuGet], slices.Concat(byProtocol[ProtocolNpm], byProtocol[ProtocolPyPI], byProtocol[ProtocolHex]); len(nuget) > 0 && len(others) > 0 {
			checks = append(checks, Check{
				Code:        "feed_protocol_conflict",
				Status:      StatusWarning,
				Summary:     fmt.Sprintf("NuGet clients (%s) and clients of another Artifact Protocol (%s) both point at Feed %s, but a Feed serves one Artifact Protocol.", strings.Join(nuget, ", "), strings.Join(others, ", "), slug),
				Remediation: "Give each Artifact Protocol its own Feed and point each client at the matching one.",
				Feed:        slug,
			})
		}
		if hex, others := byProtocol[ProtocolHex], slices.Concat(byProtocol[ProtocolNpm], byProtocol[ProtocolPyPI]); len(hex) > 0 && len(others) > 0 {
			checks = append(checks, Check{
				Code:        "feed_protocol_conflict",
				Status:      StatusWarning,
				Summary:     fmt.Sprintf("Hex clients (%s) and clients of another Artifact Protocol (%s) both point at Feed %s, but a Feed serves one Artifact Protocol.", strings.Join(hex, ", "), strings.Join(others, ", "), slug),
				Remediation: "Give each Artifact Protocol its own Feed and point each client at the matching one.",
				Feed:        slug,
			})
		}
		if len(byProtocol[ProtocolNpm]) == 0 || len(byProtocol[ProtocolPyPI]) == 0 {
			continue
		}
		checks = append(checks, Check{
			Code:        "feed_protocol_conflict",
			Status:      StatusWarning,
			Summary:     fmt.Sprintf("npm clients (%s) and Python clients (%s) both point at Feed %s, but a Feed serves one Artifact Protocol.", strings.Join(byProtocol[ProtocolNpm], ", "), strings.Join(byProtocol[ProtocolPyPI], ", "), slug),
			Remediation: "Give each Artifact Protocol its own Feed and point each client at the matching one.",
			Feed:        slug,
		})
	}
	return checks
}

func formatCommittedFeedNames(committed map[string]bool) string {
	keys := sortedKeys(committed)
	if len(keys) > maxListedCommittedFeeds {
		return fmt.Sprintf("%s, and %d more", strings.Join(keys[:maxListedCommittedFeeds], ", "), len(keys)-maxListedCommittedFeeds)
	}
	return strings.Join(keys, ", ")
}

func ciFeedChecks(declarations []Declaration, committed map[string]bool) []Check {
	return ciFeedChecksWithProtocols(declarations, committed, nil)
}

func ciFeedChecksWithProtocols(declarations []Declaration, committed map[string]bool, committedByProtocol map[ArtifactProtocol]map[string]bool) []Check {
	if len(committed) == 0 {
		return nil
	}
	allCommittedNames := formatCommittedFeedNames(committed)
	type mismatchKey struct {
		source string
		slug   string
	}
	seen := map[mismatchKey]bool{}
	var checks []Check
	for _, declaration := range declarations {
		if declaration.Client != githubActionsClient || declaration.Feed == nil || committed[declaration.Feed.Slug()] || declaration.ambiguousProtocol {
			continue
		}
		committedNames := allCommittedNames
		if declaration.Protocol != ProtocolUnknown && len(committedByProtocol) > 0 {
			matchingProtocol := committedByProtocol[declaration.Protocol]
			if len(matchingProtocol) == 0 {
				continue
			}
			committedNames = formatCommittedFeedNames(matchingProtocol)
		}
		key := mismatchKey{source: declaration.Source, slug: declaration.Feed.Slug()}
		if seen[key] {
			continue
		}
		seen[key] = true
		if len(checks) >= maxCIFeedMismatchChecks {
			break
		}
		checks = append(checks, check(
			"ci_feed_mismatch",
			StatusWarning,
			fmt.Sprintf("%s mints a Token for Feed %s, but the committed package-client configuration points at %s.", declaration.Source, declaration.Feed.Slug(), committedNames),
			"Use the same Feed in the workflow's setup-maze step and in the committed client configuration.",
		).at(declaration.Source).forFeed(*declaration.Feed))
	}
	return checks
}

type feedProbeOutcome struct {
	probed   bool
	source   tokensource.Source
	result   ProbeResult
	protocol ArtifactProtocol
	note     *NotChecked
}

// probeFeeds probes configured Feeds concurrently (up to maxProbedFeeds) and
// cancels sibling probes on the first sign that PackageMaze cannot be reached
// or is throttling this client, so a run never waits out several timeouts or
// feeds the throttle. Results are folded in original Feed order.
func probeFeeds(ctx context.Context, prober Prober, feeds []FeedReport, tokens map[string]tokensource.Source, otherDomain map[string]tokensource.Source, allowUnknownProtocol bool) ([]Check, []NotChecked) {
	outcomes := make([]feedProbeOutcome, len(feeds))
	probeCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var wg sync.WaitGroup
	probedCount := 0
	for position, feed := range feeds {
		if feed.Protocol == ProtocolUnknown && !allowUnknownProtocol {
			outcomes[position].note = &NotChecked{
				Check:  "live_token_check",
				Reason: fmt.Sprintf("Feed %s was not probed because its Artifact Protocol could not be determined from workflow configuration alone; pass --feed %s to probe it.", feed.Slug(), feed.Slug()),
			}
			continue
		}
		if probedCount >= maxProbedFeeds {
			outcomes[position].note = &NotChecked{Check: "live_token_check", Reason: fmt.Sprintf("Feed %s was not probed; at most %d Feeds are probed per run. Pass --feed to choose.", feed.Slug(), maxProbedFeeds)}
			continue
		}
		source, ok := tokens[feed.Organization]
		if !ok {
			if other, mismatched := otherDomain[feed.Organization]; mismatched {
				outcomes[position].note = &NotChecked{Check: "live_token_check", Reason: fmt.Sprintf("Feed %s was not probed; profile %s belongs to another Package Client Domain.", feed.Slug(), servertext.Line(other.Name))}
			} else {
				outcomes[position].note = &NotChecked{Check: "live_token_check", Reason: fmt.Sprintf("Feed %s was not probed; no Token was chosen for Organization %s.", feed.Slug(), feed.Organization)}
			}
			continue
		}
		probedCount++
		outcomes[position].probed = true
		outcomes[position].source = source
		wg.Add(1)
		go func(index int, target FeedReport, token string) {
			defer wg.Done()
			result, protocol := probeFeed(probeCtx, prober, target, token)
			outcomes[index].result = result
			outcomes[index].protocol = protocol
			if result.Outcome == ProbeUnreachable || result.Outcome == ProbeThrottled {
				cancel()
			}
		}(position, feed, source.Token)
	}
	wg.Wait()

	var checks []Check
	var notes []NotChecked
	for position, feed := range feeds {
		outcome := outcomes[position]
		if outcome.note != nil {
			notes = append(notes, *outcome.note)
			continue
		}
		if !outcome.probed {
			continue
		}
		checks = append(checks, probeCheck(outcome.result, feed.Feed, outcome.protocol, outcome.source))
		switch outcome.result.Outcome {
		case ProbeTokenRejected:
			notes = append(notes, NotChecked{Check: "token_rejection_reason", Reason: "PackageMaze does not tell package clients why it refused a request, so maze doctor cannot distinguish an expired, revoked, wrong-Feed, or read-less Token, or a Feed that does not exist."})
		case ProbeUnreachable, ProbeThrottled:
			for _, remaining := range feeds[position+1:] {
				notes = append(notes, NotChecked{Check: "live_token_check", Reason: fmt.Sprintf("Feed %s was not probed after the previous request %s.", remaining.Slug(), map[ProbeOutcome]string{ProbeUnreachable: "could not reach PackageMaze", ProbeThrottled: "was throttled"}[outcome.result.Outcome])})
			}
			return checks, notes
		}
	}
	return checks, notes
}

// probeFeed probes with the protocol the configuration implies; when no client
// file told us which, it asks as an npm client first. A refusal ends the search
// there, because PackageMaze counts refused Tokens and would refuse this one for
// any protocol; no Feed means the Token is good and the protocol another one, so
// the PyPI, NuGet, Maven, and Hex questions follow. A Hex Feed refuses a PyPI client
// even with a good Token, so that one refusal leads to the Hex question too. A
// Hex Feed never says that it does not exist, so that answer counts only when
// the Token is accepted or paused.
func probeFeed(ctx context.Context, prober Prober, feed FeedReport, token string) (ProbeResult, ArtifactProtocol) {
	if feed.Protocol != ProtocolUnknown {
		return prober.Probe(ctx, ProbeRequest{Feed: feed.Feed, Protocol: feed.Protocol, Token: token}), feed.Protocol
	}
	result := prober.Probe(ctx, ProbeRequest{Feed: feed.Feed, Protocol: ProtocolNpm, Token: token})
	if result.Outcome != ProbeFeedNotFound {
		return result, ProtocolNpm
	}
	result = prober.Probe(ctx, ProbeRequest{Feed: feed.Feed, Protocol: ProtocolPyPI, Token: token})
	if result.Outcome == ProbeFeedNotFound {
		for _, protocol := range []ArtifactProtocol{ProtocolNuGet, ProtocolMaven} {
			other := prober.Probe(ctx, ProbeRequest{Feed: feed.Feed, Protocol: protocol, Token: token})
			// HTTP 403 comes from a Feed of this protocol that knows the Token
			// but does not let it read.
			if other.Outcome != ProbeFeedNotFound && (other.Outcome != ProbeTokenRejected || other.StatusCode == http.StatusForbidden) {
				return other, protocol
			}
		}
	}
	if result.Outcome == ProbeFeedNotFound || result.Outcome == ProbeTokenRejected {
		if hex := prober.Probe(ctx, ProbeRequest{Feed: feed.Feed, Protocol: ProtocolHex, Token: token}); hex.Outcome == ProbeAccepted || hex.Outcome == ProbeTokenPaused {
			return hex, ProtocolHex
		}
	}
	return result, ProtocolPyPI
}

func standardNotChecked() []NotChecked {
	return []NotChecked{
		{Check: "user_level_client_config", Reason: "User-level client configuration (~/.npmrc, pip and uv credentials, Poetry's auth store, the user's NuGet.Config, ~/.m2/settings.xml and conf/settings.xml of the Maven installation, ~/.gradle/gradle.properties) was not read; credentials belong there, not in the repository."},
		{Check: "package_version_policy", Reason: "Whether a specific Package Version is held by the Minimum Age Policy, blocked by a rule, or delisted was not checked; the install error names the package, and " + DocsFixAFailingInstall + " maps it to the fix."},
	}
}

func nextStep(status Status) string {
	switch status {
	case StatusNotSetUp:
		return fmt.Sprintf("Set the repository up with PackageMaze: commit the Feed Base URL for each package client and keep the Token in the environment. Start at %s (agents) or %s and %s (people).", DocsAgentQuickstart, DocsSetUpNpmAndPnpm, DocsSetUpPipUvPoetry)
	case StatusFail:
		return "Apply the next step of the first failing check, then run maze doctor again."
	case StatusWarning:
		return "The setup works; review the warnings, each names its file and fix."
	default:
		return fmt.Sprintf("The setup is healthy. If an install still fails, the cause is a specific package: a policy hold, a blocked name, or a delisted version. %s maps the symptom to the fix.", DocsFixAFailingInstall)
	}
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}
