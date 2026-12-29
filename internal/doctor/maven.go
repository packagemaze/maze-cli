package doctor

import (
	"encoding/base64"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/packagemaze/maze-cli/internal/ci"
	"github.com/packagemaze/maze-cli/internal/servertext"
	"github.com/packagemaze/maze-cli/internal/xmltree"
)

const (
	mavenClient           = "maven"
	mavenNotReadCheckName = "maven_dynamic_config"
	mavenCentralID        = "central"
	mavenCentralURL       = "https://repo.maven.apache.org/maven2/"
	maxMavenModules       = 64
)

// mavenSettingsNames are where repositories commit a settings.xml for CI.
var mavenSettingsNames = []string{"settings.xml", ".mvn/settings.xml"}

var (
	mavenReference      = regexp.MustCompile(`\$\{[^}]+\}`)
	mavenArgument       = regexp.MustCompile(`"[^"]*"|'[^']*'|\S+`)
	mavenWagonTLSSwitch = regexp.MustCompile(`^(maven\.wagon\.http\.ssl\.(?:insecure|allowall|ignore\.validity\.dates))(?:=(.*))?$`)
	mavenResolverTLS    = regexp.MustCompile(`^(aether\.(connector|transport)\.https\.securityMode(?:\.([^\s=]+))?)=(.*)$`)
	encryptedPassword   = regexp.MustCompile(`^\{.+\}$`)
)

type mavenRepository struct {
	id      string
	url     string
	file    string
	plugins bool
}

type mavenMirror struct {
	id       string
	mirrorOf string
	url      string
	file     string
}

// scanMaven reads the POMs of the directory, its parents, and its modules, the
// committed settings.xml files, and the arguments Maven takes from .mvn.
func scanMaven(p *project, domain packageClientDomain, env ci.LookupEnv) reading {
	var result reading
	poms := p.mavenPOMs()
	settings, arguments := p.mavenSettings(poms)
	if len(poms) == 0 && len(settings) == 0 && len(arguments) == 0 {
		return result
	}
	result.maven = true

	var mirrors []mavenMirror
	for _, file := range settings {
		root, ok := p.mavenXML(file)
		if !ok {
			continue
		}
		result.add(mavenServerChecks(file.path, root)...)
		for _, node := range childrenOf(root.Child("mirrors"), "mirror") {
			mirrors = append(mirrors, mavenMirror{id: childText(node, "id"), mirrorOf: childText(node, "mirrorOf"), url: childText(node, "url"), file: file.path})
		}
	}
	var repositories []mavenRepository
	for _, file := range slices.Concat(poms, settings) {
		root, ok := p.mavenXML(file)
		if !ok {
			continue
		}
		properties := map[string]string{}
		if node := root.Child("properties"); node != nil {
			for _, property := range node.Children {
				properties[property.Name] = strings.TrimSpace(property.Text)
			}
		}
		holders := []*xmltree.Node{root}
		holders = append(holders, childrenOf(root.Child("profiles"), "profile")...)
		for _, holder := range holders {
			for _, group := range []struct{ list, item string }{{"repositories", "repository"}, {"pluginRepositories", "pluginRepository"}} {
				for _, node := range childrenOf(holder.Child(group.list), group.item) {
					repositories = append(repositories, mavenRepository{id: childText(node, "id"), url: mavenValue(childText(node, "url"), properties), file: file.path, plugins: group.item == "pluginRepository"})
				}
			}
			if target := holder.Child("distributionManagement").Child("repository"); target != nil {
				result.mavenURL(p, domain, file.path, "distributionManagement.repository", mavenValue(childText(target, "url"), properties))
			}
		}
	}
	target := result.mavenRoutes(p, domain, repositories, mirrors)
	result.mavenTLSChecks(target, arguments, env)
	files := slices.Concat(settings, poms)
	for _, list := range arguments {
		files = append(files, list.file)
	}
	result.mavenTokenChecks(files)
	return result
}

func childrenOf(node *xmltree.Node, name string) []*xmltree.Node {
	if node == nil {
		return nil
	}
	var children []*xmltree.Node
	for _, child := range node.Children {
		if child.Name == name {
			children = append(children, child)
		}
	}
	return children
}

func childText(node *xmltree.Node, name string) string {
	if child := node.Child(name); child != nil {
		return strings.TrimSpace(child.Text)
	}
	return ""
}

// mavenValue fills in properties the same file defines. Anything else, such as
// ${env.NAME}, stays a reference.
func mavenValue(value string, properties map[string]string) string {
	return mavenReference.ReplaceAllStringFunc(value, func(reference string) string {
		if known, ok := properties[reference[2:len(reference)-1]]; ok {
			return known
		}
		return reference
	})
}

func (p *project) mavenXML(file projectFile) (*xmltree.Node, bool) {
	root, err := xmltree.Parse([]byte(file.content))
	if err != nil {
		note := NotChecked{Check: mavenNotReadCheckName, Reason: fmt.Sprintf("%s could not be read as XML, so its repositories were not checked.", servertext.Line(file.path))}
		if !slices.Contains(p.notes, note) {
			p.notes = append(p.notes, note)
		}
		return nil, false
	}
	return root, true
}

// mavenPOMs returns the POMs of the directory and its parents, and the modules
// the directory's own POM lists, at any depth.
func (p *project) mavenPOMs() []projectFile {
	var poms []projectFile
	seen := map[string]bool{}
	for _, dir := range p.dirs {
		if file, outcome := p.read(path.Join(dir, "pom.xml")); outcome == readOK {
			poms = append(poms, file)
			seen[file.path] = true
		}
	}
	if len(poms) == 0 || path.Dir(poms[0].path) != path.Clean(p.dirs[0]) {
		return poms
	}
	modules := 0
	for queue := poms[:1:1]; len(queue) > 0; queue = queue[1:] {
		root, err := xmltree.Parse([]byte(queue[0].content))
		if err != nil {
			continue
		}
		root.Walk(func(node *xmltree.Node) {
			// Maven 4 calls modules subprojects.
			if node.Name != "module" && node.Name != "subproject" {
				return
			}
			location := path.Join(path.Dir(queue[0].path), strings.ReplaceAll(strings.TrimSpace(node.Text), `\`, "/"))
			if path.Ext(location) != ".xml" {
				location = path.Join(location, "pom.xml")
			}
			if seen[location] || !fs.ValidPath(location) {
				return
			}
			seen[location] = true
			if modules++; modules > maxMavenModules {
				if modules == maxMavenModules+1 {
					p.notes = append(p.notes, NotChecked{Check: "file_count", Reason: fmt.Sprintf("%s lists more modules; only the first %d were read.", servertext.Line(poms[0].path), maxMavenModules)})
				}
				return
			}
			if file, outcome := p.read(location); outcome == readOK {
				poms = append(poms, file)
				queue = append(queue, file)
			}
		})
	}
	return poms
}

type mavenArguments struct {
	source string
	// file is empty for arguments from the environment.
	file   projectFile
	values []string
}

// mavenSettings returns the committed settings files, those .mvn/maven.config
// names included, and the arguments of the nearest .mvn folder. A settings.xml
// alone does not make a Maven project: other tools use the name too.
func (p *project) mavenSettings(poms []projectFile) ([]projectFile, []mavenArguments) {
	names := slices.Clone(mavenSettingsNames)
	var arguments []mavenArguments
	for _, name := range []string{".mvn/maven.config", ".mvn/jvm.config"} {
		file, ok := p.nearest(name)
		if !ok {
			continue
		}
		var values []string
		for _, value := range mavenArgument.FindAllString(file.content, -1) {
			values = append(values, strings.Trim(value, `"'`))
		}
		arguments = append(arguments, mavenArguments{source: file.path, file: file, values: values})
		for index, value := range values {
			named := ""
			switch {
			case (value == "-s" || value == "--settings") && index+1 < len(values):
				named = values[index+1]
			case strings.HasPrefix(value, "--settings="):
				named = strings.TrimPrefix(value, "--settings=")
			}
			if named = path.Clean(strings.ReplaceAll(named, `\`, "/")); named != "." && fs.ValidPath(named) && !slices.Contains(names, named) {
				names = append(names, named)
			}
		}
	}
	var files []projectFile
	for _, name := range names {
		file, ok := p.nearest(name)
		if !ok {
			continue
		}
		root, err := xmltree.Parse([]byte(file.content))
		foreign := err == nil && root.Name != "settings" || err != nil && len(poms) == 0
		if foreign && !containsLiteralTokenSecret(file.content) {
			continue
		}
		files = append(files, file)
	}
	return files, arguments
}

func mavenServerChecks(file string, root *xmltree.Node) []Check {
	var checks []Check
	for _, server := range childrenOf(root.Child("servers"), "server") {
		for _, key := range []string{"password", "passphrase"} {
			checks = append(checks, mavenSecretCheck(file, "servers."+childText(server, "id")+"."+key, childText(server, key))...)
		}
		// Maven sends configured headers with each request to the server, in
		// httpHeaders or, with the wagon transport, in httpConfiguration.
		server.Child("configuration").Walk(func(node *xmltree.Node) {
			for _, header := range []string{"Authorization", "Proxy-Authorization"} {
				if strings.EqualFold(childText(node, "name"), header) {
					checks = append(checks, mavenSecretCheck(file, "servers."+childText(server, "id")+".httpHeaders."+header, childText(node, "value"))...)
				}
			}
		})
	}
	return checks
}

// mavenSecretCheck reports a value that is not only a ${reference}, with or
// without the scheme of an Authorization header in front of it.
func mavenSecretCheck(file string, setting string, value string) []Check {
	secret := value
	if scheme, rest, found := strings.Cut(value, " "); found && (strings.EqualFold(scheme, "Bearer") || strings.EqualFold(scheme, "Basic")) {
		secret = strings.TrimSpace(rest)
		if decoded, err := base64.StdEncoding.DecodeString(secret); err == nil && containsLiteralTokenSecret(string(decoded)) {
			return []Check{literalTokenCheck(servertext.Line(file), servertext.Line(setting))}
		}
	}
	if mavenReference.ReplaceAllString(secret, "") == "" {
		return nil
	}
	if containsLiteralTokenSecret(secret) && !encryptedPassword.MatchString(secret) {
		return []Check{literalTokenCheck(servertext.Line(file), servertext.Line(setting))}
	}
	return []Check{committedCredentialCheck(servertext.Line(file), servertext.Line(setting))}
}

// mavenTokenChecks finds a Token anywhere else in the files, such as a POM
// property, an argument, or a comment. A file already reported is left out.
func (r *reading) mavenTokenChecks(files []projectFile) {
	for _, file := range files {
		at := servertext.Line(file.path)
		if !containsLiteralTokenSecret(file.content) || slices.ContainsFunc(r.checks, func(item Check) bool {
			return item.Code == "client_config_contains_literal_token" && item.Source == at
		}) {
			continue
		}
		setting := "the file"
		if root, err := xmltree.Parse([]byte(file.content)); err == nil {
			root.Walk(func(node *xmltree.Node) {
				if containsLiteralTokenSecret(node.Text) {
					setting = servertext.Line(node.Name)
				}
			})
		}
		r.add(literalTokenCheck(at, setting))
	}
}

// mavenURL records one repository address and, when it names a Feed, checks
// that it is the Feed Base URL. Maven and Gradle accept it with and without the
// slash at the end.
func (r *reading) mavenURL(p *project, domain packageClientDomain, file string, setting string, rawURL string) *Feed {
	return r.jvmRepositoryURL(p, domain, file, mavenClient, mavenNotReadCheckName, setting, rawURL)
}

func (r *reading) jvmRepositoryURL(p *project, domain packageClientDomain, file string, client string, dynamicCheck string, setting string, rawURL string) *Feed {
	if strings.Contains(rawURL, "$") {
		p.notes = append(p.notes, NotChecked{Check: dynamicCheck, Reason: fmt.Sprintf("%s computes the address of %s, so it was not checked.", servertext.Line(file), servertext.Line(setting))})
		return nil
	}
	if !isHTTPSource(rawURL) {
		return nil
	}
	declaration, rest, plain := domain.declarationOfAnyScheme(file, client, ProtocolMaven, setting, rawURL)
	r.declare(declaration)
	r.add(urlCredentialChecks(declaration.Source, declaration.Setting, rawURL, true)...)
	if declaration.Feed == nil {
		return nil
	}
	feed := *declaration.Feed
	switch {
	case plain:
		r.add(wrongRegistryCheck(declaration, feed.BaseURL, "a Feed is reached over https only"))
	case rest != "" && rest != "/":
		r.add(wrongRegistryCheck(declaration, feed.BaseURL, "a Maven repository is the Feed Base URL itself"))
	default:
		r.add(readyCheck(declaration, fmt.Sprintf("%s points %s at Feed %s.", declaration.Source, clientLabel(client), feed.Slug())))
	}
	return declaration.Feed
}

func clientLabel(client string) string {
	if client == gradleClient {
		return "Gradle"
	}
	return "Maven"
}

// mavenRoutes follows each repository through the committed mirrors and
// reports those that lead elsewhere, once a Feed is among them. Maven always
// adds Maven Central unless a repository with the ID central takes its place.
func (r *reading) mavenRoutes(p *project, domain packageClientDomain, repositories []mavenRepository, mirrors []mavenMirror) *Feed {
	var target *Feed
	var named string
	feedOf := map[string]*Feed{}
	record := func(file string, setting string, rawURL string) {
		feed := r.mavenURL(p, domain, file, setting, rawURL)
		if feed == nil {
			return
		}
		feedOf[rawURL] = feed
		if target == nil {
			target, named = feed, file
		}
	}
	for _, mirror := range mirrors {
		record(mirror.file, "mirrors."+mirror.id, mirror.url)
	}
	for _, repository := range repositories {
		record(repository.file, mavenSetting(repository), repository.url)
	}
	if target == nil {
		return nil
	}
	for _, plugins := range []bool{false, true} {
		if !slices.ContainsFunc(repositories, func(repository mavenRepository) bool {
			return repository.plugins == plugins && repository.id == mavenCentralID
		}) {
			repositories = append(repositories, mavenRepository{id: mavenCentralID, url: mavenCentralURL, plugins: plugins})
		}
	}
	at := servertext.Line(named)
	var central []string
	for _, repository := range repositories {
		address := repository.url
		if mirror, ok := mirrorFor(mirrors, repository); ok {
			address = mirror.url
		}
		if feedOf[address] != nil || strings.Contains(address, "$") || !isHTTPSource(address) {
			continue
		}
		if repository.file == "" && address == mavenCentralURL {
			kind := "packages"
			if repository.plugins {
				kind = "plugins"
			}
			central = append(central, kind)
			continue
		}
		from := servertext.Line(firstNonEmpty(repository.file, named))
		r.add(check(
			"registry_route_bypasses_packagemaze",
			StatusWarning,
			fmt.Sprintf("%s takes %s from %s, outside Feed %s.", from, servertext.Line(mavenSetting(repository)), urlHost(address), target.Slug()),
			"Prefer linking that repository to the Feed and removing it here, so every build goes through PackageMaze. Keep it only for an intentional gradual migration.",
		).at(from).forFeed(*target))
	}
	if len(central) > 0 {
		r.add(check(
			"registry_route_bypasses_packagemaze",
			StatusWarning,
			fmt.Sprintf("%s names Feed %s, but Maven still takes %s from Maven Central when the Feed does not serve them, unless a mirror in your user-level settings.xml covers it.", at, target.Slug(), strings.Join(central, " and ")),
			"Add a mirror with <mirrorOf>*</mirrorOf> and the Feed Base URL to settings.xml, or give the Feed's repository and pluginRepository the ID central.",
		).at(at).forFeed(*target))
	}
	return target
}

func mavenSetting(repository mavenRepository) string {
	list := "repositories."
	if repository.plugins {
		list = "pluginRepositories."
	}
	return list + repository.id
}

// mirrorFor picks a mirror as Maven does: one that names the repository's ID
// first, then the first one whose pattern matches.
func mirrorFor(mirrors []mavenMirror, repository mavenRepository) (mavenMirror, bool) {
	for _, mirror := range mirrors {
		if mirror.mirrorOf == repository.id {
			return mirror, true
		}
	}
	for _, mirror := range mirrors {
		matched := false
		for _, pattern := range strings.Split(mirror.mirrorOf, ",") {
			pattern = strings.TrimSpace(pattern)
			if excluded, ok := strings.CutPrefix(pattern, "!"); ok {
				if excluded == repository.id {
					matched = false
					break
				}
				continue
			}
			plainHTTP := strings.HasPrefix(strings.ToLower(repository.url), "http://")
			if pattern == "*" || pattern == repository.id || pattern == "external:*" || (pattern == "external:http:*" && plainHTTP) {
				matched = true
			}
		}
		if matched {
			return mirror, true
		}
	}
	return mavenMirror{}, false
}

// mavenDefinitions returns the name=value of each property the arguments set, in
// every spelling Maven accepts: -Dname, -D name, --define name, --define=name.
func mavenDefinitions(arguments []string) []string {
	var definitions []string
	for index, argument := range arguments {
		argument = strings.NewReplacer(`"`, "", "'", "").Replace(argument)
		definition, long := strings.CutPrefix(argument, "--define=")
		switch {
		case long:
		case argument == "-D" || argument == "--define":
			if index+1 == len(arguments) {
				continue
			}
			definition = strings.NewReplacer(`"`, "", "'", "").Replace(arguments[index+1])
		case strings.HasPrefix(argument, "-D"):
			definition = argument[len("-D"):]
		default:
			continue
		}
		definitions = append(definitions, definition)
	}
	return definitions
}

// mavenTLSChecks reports switches that turn the certificate check off. Maven 3.9
// and later use another HTTP client by default, which ignores the maven.wagon
// switches and has its own: aether.connector in Maven 3 and aether.transport in
// Maven 4, for every server or, with an ID at the end, for one repository.
func (r *reading) mavenTLSChecks(target *Feed, arguments []mavenArguments, env ci.LookupEnv) {
	if target == nil {
		return
	}
	for _, name := range []string{"MAVEN_OPTS", "MAVEN_ARGS"} {
		if value := envValue(env, name); value != "" {
			arguments = append(arguments, mavenArguments{source: environmentSourcePrefix + name, values: strings.Fields(value)})
		}
	}
	for _, list := range arguments {
		at := servertext.Line(list.source)
		for _, definition := range mavenDefinitions(list.values) {
			if match := mavenResolverTLS.FindStringSubmatch(definition); match != nil && strings.EqualFold(match[4], "insecure") {
				name, version, effect := servertext.Line(match[1]), "Maven", "does not check any server's certificate and could send the Token to another server"
				if match[2] == "transport" {
					version = "Maven 4"
				}
				if match[3] != "" {
					effect = fmt.Sprintf("does not check the certificate of repository %s and could send its credential to another server", servertext.Line(match[3]))
				}
				r.add(check(
					"insecure_connection_allowed",
					StatusFail,
					fmt.Sprintf("%s sets %s to insecure, so %s %s.", at, name, version, effect),
					fmt.Sprintf("Remove %s.", name),
				).at(at).forFeed(*target))
			}
			if match := mavenWagonTLSSwitch.FindStringSubmatch(definition); match != nil && (match[2] == "" || strings.EqualFold(match[2], "true")) {
				r.add(check(
					"insecure_connection_allowed",
					StatusWarning,
					fmt.Sprintf("%s sets %s, so Maven before 3.9, or a later one with the wagon transport, does not fully check a server's certificate and could send the Token to another server.", at, match[1]),
					fmt.Sprintf("Remove %s.", match[1]),
				).at(at).forFeed(*target))
			}
		}
	}
}
