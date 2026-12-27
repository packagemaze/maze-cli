package doctor

import (
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/packagemaze/maze-cli/internal/nugetxml"
	"github.com/packagemaze/maze-cli/internal/servertext"
)

const (
	nugetClient           = "nuget"
	nugetNotReadCheckName = "nuget_dynamic_config"
	nugetCredentialPrefix = "NuGetPackageSourceCredentials_"
	maxNuGetProjectFiles  = 64
)

// nugetConfigNames are the spellings NuGet looks for on a case-sensitive file
// system. It reads only the first one a directory has.
var nugetConfigNames = []string{"nuget.config", "NuGet.config", "NuGet.Config"}

var (
	msbuildExpression   = regexp.MustCompile(`[$@%]\(`)
	nugetEnvReference   = regexp.MustCompile(`%[^%]+%`)
	solutionProjectLine = regexp.MustCompile(`(?m)^\s*Project\("[^"]*"\)\s*=\s*"[^"]*"\s*,\s*"([^"]+)"`)
)

type nugetSource struct {
	name       string
	url        string
	file       string
	insecure   bool
	unverified bool
	feed       *Feed
}

// nugetConfig is what NuGet makes of all NuGet.Config files of the repository
// together: it reads them from the root down, and a <clear /> drops whatever
// the section held before it, user-level settings included.
type nugetConfig struct {
	sources          []*nugetSource
	sourcesCleared   bool
	disabled         map[string]bool
	mapping          map[string][]string
	requireSignature string
}

// scanNuGet reads the NuGet.Config files and the MSBuild files that can change
// the package sources. MSBuild files are programs: only literal values count.
func scanNuGet(p *project, domain packageClientDomain) reading {
	var result reading
	var config nugetConfig
	for index := len(p.dirs) - 1; index >= 0; index-- {
		file, ok := p.nugetConfigIn(p.dirs[index])
		if !ok {
			continue
		}
		root, err := nugetxml.Parse([]byte(file.content))
		if err != nil {
			p.notes = append(p.notes, NotChecked{Check: nugetNotReadCheckName, Reason: fmt.Sprintf("%s is not valid XML, so its package sources were not read.", servertext.Line(file.path))})
			continue
		}
		result.nuget = true
		config.apply(file.path, root)
		result.add(nugetSecretChecks(file.path, root)...)
	}
	target := result.nugetSources(p, domain, &config)
	result.nugetProjects(p, domain, &config, target)
	return result
}

func (p *project) nugetConfigIn(dir string) (projectFile, bool) {
	entries, err := fs.ReadDir(p.fsys, dir)
	if err != nil {
		return projectFile{}, false
	}
	for _, name := range nugetConfigNames {
		if slices.ContainsFunc(entries, func(entry fs.DirEntry) bool { return entry.Name() == name && !entry.IsDir() }) {
			file, outcome := p.read(path.Join(dir, name))
			return file, outcome == readOK
		}
	}
	for _, entry := range entries {
		if !entry.IsDir() && strings.EqualFold(entry.Name(), nugetConfigNames[0]) {
			file, outcome := p.read(path.Join(dir, entry.Name()))
			p.notes = append(p.notes, NotChecked{Check: "nuget_config_spelling", Reason: fmt.Sprintf("%s was read, but NuGet finds a file spelled that way only on Windows and macOS. On Linux it ignores the file; rename it to nuget.config.", servertext.Line(path.Join(dir, entry.Name())))})
			return file, outcome == readOK
		}
	}
	return projectFile{}, false
}

func isNuGetClear(node *nugetxml.Node) bool {
	return strings.EqualFold(node.Name, "clear")
}

func isNuGetAdd(node *nugetxml.Node) bool {
	return strings.EqualFold(node.Name, "add")
}

func nugetSection(root *nugetxml.Node, name string) []*nugetxml.Node {
	if section := root.Child(name); section != nil {
		return section.Children
	}
	return nil
}

func (c *nugetConfig) apply(file string, root *nugetxml.Node) {
	for _, item := range nugetSection(root, "packageSources") {
		switch {
		case isNuGetClear(item):
			c.sources = nil
			c.sourcesCleared = true
		case isNuGetAdd(item):
			source := &nugetSource{
				name:       strings.TrimSpace(item.Attributes["key"]),
				url:        strings.TrimSpace(item.Attributes["value"]),
				file:       file,
				insecure:   strings.EqualFold(item.Attributes["allowInsecureConnections"], "true"),
				unverified: strings.EqualFold(item.Attributes["disableTLSCertificateValidation"], "true"),
			}
			c.sources = slices.DeleteFunc(c.sources, func(other *nugetSource) bool { return strings.EqualFold(other.name, source.name) })
			c.sources = append(c.sources, source)
		}
	}
	for _, item := range nugetSection(root, "disabledPackageSources") {
		switch {
		case isNuGetClear(item):
			c.disabled = nil
		case isNuGetAdd(item):
			if c.disabled == nil {
				c.disabled = map[string]bool{}
			}
			c.disabled[strings.ToLower(item.Attributes["key"])] = strings.EqualFold(item.Attributes["value"], "true")
		}
	}
	for _, item := range nugetSection(root, "packageSourceMapping") {
		if isNuGetClear(item) {
			c.mapping = nil
			continue
		}
		var patterns []string
		for _, entry := range item.Children {
			if pattern := strings.TrimSpace(entry.Attributes["pattern"]); pattern != "" {
				patterns = append(patterns, pattern)
			}
		}
		if len(patterns) > 0 {
			if c.mapping == nil {
				c.mapping = map[string][]string{}
			}
			c.mapping[strings.ToLower(item.Attributes["key"])] = patterns
		}
	}
	for _, item := range nugetSection(root, "config") {
		switch {
		case isNuGetClear(item):
			c.requireSignature = ""
		case isNuGetAdd(item) && strings.EqualFold(item.Attributes["key"], "signatureValidationMode"):
			c.requireSignature = ""
			if strings.EqualFold(strings.TrimSpace(item.Attributes["value"]), "require") {
				c.requireSignature = file
			}
		}
	}
}

// nugetSecretChecks reports a secret in any committed file, whether or not a
// nearer file overrides it. A value that is one %NAME% reference holds none.
func nugetSecretChecks(file string, root *nugetxml.Node) []Check {
	var checks []Check
	secret := func(setting string, value string) {
		value = strings.TrimSpace(value)
		if value == "" || nugetEnvReference.FindString(value) == value {
			return
		}
		source, safeSetting := servertext.Line(file), servertext.Line(setting)
		if containsLiteralTokenSecret(value) {
			checks = append(checks, literalTokenCheck(source, safeSetting))
			return
		}
		checks = append(checks, committedCredentialCheck(source, safeSetting))
	}
	for _, source := range nugetSection(root, "packageSourceCredentials") {
		for _, item := range source.Children {
			for _, key := range []string{"ClearTextPassword", "Password"} {
				if strings.EqualFold(item.Attributes["key"], key) {
					secret("packageSourceCredentials."+source.Name+"."+key, item.Attributes["value"])
				}
			}
		}
	}
	for _, item := range nugetSection(root, "apikeys") {
		if isNuGetAdd(item) {
			secret("apikeys."+redactURL(item.Attributes["key"]), item.Attributes["value"])
		}
	}
	return checks
}

// nugetSources records the package sources in effect and returns the first
// Feed among them. Without a Feed the repository does not use PackageMaze for
// NuGet, and its other choices are its own.
func (r *reading) nugetSources(p *project, domain packageClientDomain, config *nugetConfig) *Feed {
	var target *Feed
	for _, source := range config.sources {
		if nugetEnvReference.MatchString(source.url) {
			p.notes = append(p.notes, NotChecked{Check: nugetNotReadCheckName, Reason: fmt.Sprintf("%s takes the address of source %s from an environment variable, so it was not checked.", servertext.Line(source.file), servertext.Line(source.name))})
			continue
		}
		if !isHTTPSource(source.url) {
			continue
		}
		source.feed = r.nugetSource(domain, source.file, "packageSources."+source.name, source.url)
		if source.feed == nil {
			continue
		}
		r.nugetFeedSources = append(r.nugetFeedSources, source.name)
		if target == nil {
			target = source.feed
		}
	}
	if target == nil {
		return nil
	}
	for _, source := range config.sources {
		r.nugetSourceChecks(config, source, *target)
	}
	first := config.sources[slices.IndexFunc(config.sources, func(source *nugetSource) bool { return source.feed != nil })]
	if !config.sourcesCleared && len(config.mapping) == 0 {
		at := servertext.Line(first.file)
		r.add(check(
			"registry_route_bypasses_packagemaze",
			StatusWarning,
			fmt.Sprintf("%s names Feed %s, but neither clears inherited package sources nor maps packages to the Feed, so NuGet also takes packages from the sources in your user-level configuration, which is nuget.org by default.", at, target.Slug()),
			"Add <clear /> as the first entry of packageSources.",
		).at(at).forFeed(*target))
	}
	if config.requireSignature != "" {
		at := servertext.Line(config.requireSignature)
		r.add(check(
			"signature_validation_blocks_packages",
			StatusWarning,
			fmt.Sprintf("%s sets signatureValidationMode to require, so NuGet refuses every unsigned package, including unsigned ones you publish to Feed %s.", at, target.Slug()),
			"Remove signatureValidationMode, or sign your packages and list every signer under trustedSigners.",
		).at(at).forFeed(*target))
	}
	return target
}

// nugetSource records one source address and, when it names a Feed, checks that
// it is exactly the Feed's service index. A Feed address with plain http is
// still the person's intent, so it is reported rather than taken for another
// host.
func (r *reading) nugetSource(domain packageClientDomain, file string, setting string, rawURL string) *Feed {
	declaration, rest := domain.declaration(file, nugetClient, ProtocolNuGet, setting, rawURL)
	plain := false
	if declaration.Feed == nil && domain.scheme == "https" && len(rawURL) > 7 && strings.EqualFold(rawURL[:7], "http://") {
		if feed, _, ok := domain.feedFromURL("https://" + rawURL[7:]); ok {
			declaration.Feed, plain = &feed, true
		}
	}
	r.declare(declaration)
	r.add(urlCredentialChecks(declaration.Source, declaration.Setting, rawURL, true)...)
	if declaration.Feed == nil {
		return nil
	}
	feed := *declaration.Feed
	switch {
	case plain:
		r.add(wrongRegistryCheck(declaration, feed.NuGetServiceIndexURL(), "a Feed is reached over https only"))
	case rest != "/v3/index.json":
		r.add(wrongRegistryCheck(declaration, feed.NuGetServiceIndexURL(), "a NuGet package source is the Feed's service index"))
	default:
		r.add(readyCheck(declaration, fmt.Sprintf("%s points NuGet at Feed %s.", declaration.Source, feed.Slug())))
	}
	return declaration.Feed
}

func (r *reading) nugetSourceChecks(config *nugetConfig, source *nugetSource, target Feed) {
	at, name := servertext.Line(source.file), servertext.Line(source.name)
	patterns, mapped := config.mapping[strings.ToLower(source.name)]
	mapped = mapped || len(config.mapping) == 0
	disabled := config.disabled[strings.ToLower(source.name)]
	if source.feed != nil && (disabled || !mapped) {
		reason, fix := "packageSourceMapping gives it no package", fmt.Sprintf("Add <package pattern=\"*\" /> for source %s to packageSourceMapping.", name)
		if disabled {
			reason, fix = "disabledPackageSources turns it off", fmt.Sprintf("Remove %s from disabledPackageSources.", name)
		}
		r.add(check(
			"client_config_incomplete",
			StatusWarning,
			fmt.Sprintf("%s names Feed %s as source %s, but %s, so NuGet does not use it.", at, source.feed.Slug(), name, reason),
			fix,
		).at(at).forFeed(*source.feed))
	}
	if disabled || !isHTTPSource(source.url) {
		return
	}
	if source.insecure {
		r.add(check(
			"insecure_connection_allowed",
			StatusWarning,
			fmt.Sprintf("%s sets allowInsecureConnections on source %s, so NuGet accepts a plain http address for it.", at, name),
			"Remove allowInsecureConnections and use the https address.",
		).at(at).forFeed(target))
	}
	// NuGet 6.11 and later read this setting, and then send the source's
	// credential to a server with any certificate.
	if source.unverified {
		status, effect := StatusWarning, "so NuGet does not check the server's certificate and could take packages from another server"
		if source.feed != nil {
			status, effect = StatusFail, "so NuGet does not check the server's certificate and could send the Token to another server"
		}
		r.add(check(
			"insecure_connection_allowed",
			status,
			fmt.Sprintf("%s sets disableTLSCertificateValidation on source %s, %s.", at, name, effect),
			"Remove disableTLSCertificateValidation.",
		).at(at).forFeed(target))
	}
	if source.feed != nil || !mapped || nugetEnvReference.MatchString(source.url) {
		return
	}
	summary := fmt.Sprintf("%s lists source %s at %s next to Feed %s, so NuGet can take any package from there.", at, name, urlHost(source.url), target.Slug())
	if len(patterns) > 0 {
		summary = fmt.Sprintf("%s maps %s to source %s at %s, outside Feed %s.", at, servertext.Line(strings.Join(patterns, ", ")), name, urlHost(source.url), target.Slug())
	}
	r.add(check(
		"registry_route_bypasses_packagemaze",
		StatusWarning,
		summary,
		"Prefer linking that source to the Feed and removing it here, so every restore goes through PackageMaze. Keep it only for an intentional gradual migration, limited with packageSourceMapping to the package IDs it has to serve.",
	).at(at).forFeed(target))
}

// nugetProjects reads the properties that replace or extend the package sources
// from the MSBuild files of the diagnosed directory and its solutions.
func (r *reading) nugetProjects(p *project, domain packageClientDomain, config *nugetConfig, target *Feed) {
	type addition struct{ file, property, url string }
	var others []addition
	for _, file := range p.msbuildFiles() {
		root, err := nugetxml.Parse([]byte(file.content))
		if err != nil {
			p.notes = append(p.notes, NotChecked{Check: nugetNotReadCheckName, Reason: fmt.Sprintf("%s is not valid XML, so its package source settings were not read.", servertext.Line(file.path))})
			continue
		}
		root.Walk(func(node *nugetxml.Node) {
			property := node.Name
			if strings.EqualFold(property, "RestoreConfigFile") {
				p.notes = append(p.notes, NotChecked{Check: nugetNotReadCheckName, Reason: fmt.Sprintf("%s sets RestoreConfigFile, so a restore reads that file in place of the NuGet.Config files here. It was not read.", servertext.Line(file.path))})
				return
			}
			if !strings.EqualFold(property, "RestoreSources") && !strings.EqualFold(property, "RestoreAdditionalProjectSources") {
				return
			}
			computed := false
			for _, value := range strings.Split(node.Text, ";") {
				value = strings.TrimSpace(value)
				switch {
				case strings.EqualFold(value, "$("+property+")"):
				case msbuildExpression.MatchString(value):
					computed = true
				case isHTTPSource(value):
					if feed := r.nugetSource(domain, file.path, property, value); feed == nil {
						others = append(others, addition{file: file.path, property: property, url: value})
					} else if target == nil {
						target = feed
					}
				}
			}
			if computed {
				p.notes = append(p.notes, NotChecked{Check: nugetNotReadCheckName, Reason: fmt.Sprintf("%s computes part of %s, so those package sources were not checked.", servertext.Line(file.path), servertext.Line(property))})
			}
		})
	}
	if target == nil || len(config.mapping) > 0 {
		return
	}
	for _, other := range others {
		at, property := servertext.Line(other.file), servertext.Line(other.property)
		r.add(check(
			"registry_route_bypasses_packagemaze",
			StatusWarning,
			fmt.Sprintf("%s sets %s to %s, outside Feed %s.", at, property, urlHost(other.url), target.Slug()),
			fmt.Sprintf("Remove that address from %s, so every restore goes through PackageMaze.", property),
		).at(at).forFeed(*target))
	}
}

func isHTTPSource(value string) bool {
	lower := strings.ToLower(value)
	return strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "http://")
}

func isMSBuildProject(name string) bool {
	switch strings.ToLower(path.Ext(name)) {
	case ".csproj", ".fsproj", ".vbproj":
		return true
	default:
		return false
	}
}

func isSolution(name string) bool {
	extension := strings.ToLower(path.Ext(name))
	return extension == ".sln" || extension == ".slnx"
}

// msbuildFiles returns the shared property files MSBuild would import for the
// diagnosed directory, its projects, and the projects its solutions list.
func (p *project) msbuildFiles() []projectFile {
	var files []projectFile
	for _, name := range []string{"Directory.Build.props", "Directory.Build.targets", "Directory.Packages.props"} {
		if file, ok := p.nearest(name); ok {
			files = append(files, file)
		}
	}
	projects, _ := p.matching(p.dirs[0], isMSBuildProject)
	files = append(files, projects...)
	seen := map[string]bool{}
	for _, file := range projects {
		seen[file.path] = true
	}
	solutions, _ := p.matching(p.dirs[0], isSolution)
	for _, solution := range solutions {
		for _, listed := range solutionProjects(solution) {
			projectPath := path.Join(p.dirs[0], strings.ReplaceAll(listed, `\`, "/"))
			if !isMSBuildProject(projectPath) || seen[projectPath] || !fs.ValidPath(projectPath) {
				continue
			}
			if len(seen) >= maxNuGetProjectFiles {
				p.notes = append(p.notes, NotChecked{Check: "file_count", Reason: fmt.Sprintf("%s lists more projects; only the first %d were read.", servertext.Line(solution.path), maxNuGetProjectFiles)})
				return files
			}
			seen[projectPath] = true
			if file, outcome := p.read(projectPath); outcome == readOK {
				files = append(files, file)
			}
		}
	}
	return files
}

func solutionProjects(solution projectFile) []string {
	var projects []string
	if strings.EqualFold(path.Ext(solution.path), ".slnx") {
		root, err := nugetxml.Parse([]byte(solution.content))
		if err != nil {
			return nil
		}
		root.Walk(func(node *nugetxml.Node) {
			if node.Name == "Project" {
				projects = append(projects, node.Attributes["Path"])
			}
		})
		return projects
	}
	for _, match := range solutionProjectLine.FindAllStringSubmatch(solution.content, -1) {
		projects = append(projects, match[1])
	}
	return projects
}
