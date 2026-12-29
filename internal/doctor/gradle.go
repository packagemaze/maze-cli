package doctor

import (
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/packagemaze/maze-cli/internal/servertext"
)

const (
	gradleClient           = "gradle"
	gradleNotReadCheckName = "gradle_dynamic_config"
	maxGradleProjects      = 64
)

var (
	gradleBlockName       = regexp.MustCompile(`([A-Za-z_]\w*)\s*(?:<[^<>]*>)?\s*(?:\([^()]*(?:\([^()]*\)[^()]*)*\))?\s*$`)
	gradleWellKnown       = regexp.MustCompile(`\b(mavenCentral|google|gradlePluginPortal|jcenter)\s*\(`)
	gradleInlineURL       = regexp.MustCompile(`\bmaven\s*\(\s*(?:url\s*=\s*)?(?:uri\s*\(\s*)?["']([^"'\n]*)["']`)
	gradleURL             = regexp.MustCompile(`\b(?:url\s*=?|setUrl)\s*\(?\s*(?:(?:uri|URI\.create)\s*\(\s*)?["']([^"'\n]*)["']`)
	gradleURLSetting      = regexp.MustCompile(`\b(?:url\b|setUrl\b)`)
	gradleInsecure        = regexp.MustCompile(`\b(?:(?:isA|a)llowInsecureProtocol\s*=?\s*true|setAllowInsecureProtocol\s*\(\s*true)`)
	gradleLiteralPassword = regexp.MustCompile(`\b(?:password\s*=?|setPassword)\s*\(?\s*["']([^"'\n]+)["']`)
	gradleInclude         = regexp.MustCompile(`(?m)^\s*include\b\s*\(?((?:\s*["'][^"'\n]+["']\s*,?)+)`)
	gradleString          = regexp.MustCompile(`["']([^"'\n]+)["']`)
	gradleSecretProperty  = regexp.MustCompile(`(?i)(password|token|secret|apikey)$`)
)

var gradleWellKnownHosts = map[string]string{
	"mavenCentral":       "Maven Central",
	"google":             "Google's Maven repository",
	"gradlePluginPortal": "the Gradle Plugin Portal",
	"jcenter":            "JCenter",
}

// gradleBlock is one { } of a build script. own is its code without the code
// of the blocks inside it.
type gradleBlock struct {
	name     string
	header   string
	own      strings.Builder
	parent   *gradleBlock
	children []*gradleBlock
}

func (b *gradleBlock) inside(match func(*gradleBlock) bool) bool {
	for block := b; block != nil; block = block.parent {
		if match(block) {
			return true
		}
	}
	return false
}

func (b *gradleBlock) walk(visit func(*gradleBlock)) {
	visit(b)
	for _, child := range b.children {
		child.walk(visit)
	}
}

// parseGradle splits a Kotlin or Groovy build script into its blocks. Scripts
// are programs and are never run, so this knows only braces, strings, and
// comments.
func parseGradle(content string) *gradleBlock {
	root := &gradleBlock{}
	current := root
	for index := 0; index < len(content); {
		rest := content[index:]
		switch {
		case strings.HasPrefix(rest, "//"):
			end := strings.IndexByte(rest, '\n')
			if end < 0 {
				return root
			}
			index += end
		case strings.HasPrefix(rest, "/*"):
			end := strings.Index(rest[2:], "*/")
			if end < 0 {
				return root
			}
			index += end + 4
		case rest[0] == '"' || rest[0] == '\'':
			length := gradleStringLength(rest)
			current.own.WriteString(rest[:length])
			index += length
		case rest[0] == '{':
			text := strings.TrimSpace(current.own.String())
			header := strings.TrimSpace(text[strings.LastIndexAny(text, ";\n")+1:])
			block := &gradleBlock{header: header, parent: current}
			if match := gradleBlockName.FindStringSubmatch(header); match != nil {
				block.name = match[1]
			}
			current.children = append(current.children, block)
			current = block
			index++
		case rest[0] == '}':
			if current.parent != nil {
				current = current.parent
				current.own.WriteByte('\n')
			}
			index++
		default:
			current.own.WriteByte(rest[0])
			index++
		}
	}
	return root
}

func gradleStringLength(text string) int {
	quote := text[:1]
	if triple := strings.Repeat(quote, 3); strings.HasPrefix(text, triple) {
		if end := strings.Index(text[3:], triple); end >= 0 {
			return end + 6
		}
		return len(text)
	}
	for index := 1; index < len(text); index++ {
		switch text[index] {
		case '\\':
			index++
		case quote[0]:
			return index + 1
		case '\n':
			return index
		}
	}
	return len(text)
}

type gradleRepository struct {
	file    string
	setting string
	source  string
}

// scanGradle reads the build scripts of the directory, the repository root, and
// the projects the directory's settings script includes.
func scanGradle(p *project, domain packageClientDomain) reading {
	var result reading
	scripts := p.gradleScripts()
	if len(scripts) == 0 {
		return result
	}
	result.gradle = true
	var target *Feed
	var others []gradleRepository
	var insecure []gradleRepository
	for _, script := range scripts {
		at := servertext.Line(script.path)
		if containsLiteralTokenSecret(script.content) {
			result.add(literalTokenCheck(at, "the build script"))
		}
		parseGradle(script.content).walk(func(block *gradleBlock) {
			own := block.own.String()
			if block.name == "credentials" {
				for _, match := range gradleLiteralPassword.FindAllStringSubmatch(own, -1) {
					if !strings.Contains(match[1], "$") && !containsLiteralTokenSecret(match[1]) {
						result.add(committedCredentialCheck(at, "credentials.password"))
					}
				}
			}
			if !block.inside(func(block *gradleBlock) bool { return block.name == "repositories" }) {
				return
			}
			publishing := block.inside(func(block *gradleBlock) bool {
				return block.name == "publishing" || strings.Contains(block.header, "PublishingExtension")
			})
			setting := "repositories.maven"
			if publishing {
				setting = "publishing.repositories.maven"
			}
			var urls []string
			for _, match := range gradleInlineURL.FindAllStringSubmatch(own, -1) {
				urls = append(urls, match[1])
			}
			if block.name == "maven" {
				if match := gradleURL.FindStringSubmatch(own); match != nil {
					urls = append(urls, match[1])
				} else if gradleURLSetting.MatchString(own) {
					urls = append(urls, "$")
				}
				if gradleInsecure.MatchString(own) {
					insecure = append(insecure, gradleRepository{file: at, setting: setting})
				}
			}
			for _, url := range urls {
				feed := result.jvmRepositoryURL(p, domain, script.path, gradleClient, gradleNotReadCheckName, setting, url)
				if feed != nil && target == nil {
					target = feed
				}
				if feed == nil && !publishing && isHTTPSource(url) && !strings.Contains(url, "$") {
					others = append(others, gradleRepository{file: at, setting: setting, source: urlHost(url)})
				}
			}
			if !publishing {
				for _, match := range gradleWellKnown.FindAllStringSubmatch(gradleString.ReplaceAllString(own, `""`), -1) {
					others = append(others, gradleRepository{file: at, setting: match[1] + "()", source: gradleWellKnownHosts[match[1]]})
				}
			}
		})
	}
	if file, ok := p.nearest("gradle.properties"); ok {
		result.add(gradlePropertyChecks(file)...)
	}
	if target == nil {
		return result
	}
	seen := map[gradleRepository]bool{}
	for _, other := range others {
		if seen[other] {
			continue
		}
		seen[other] = true
		result.add(check(
			"registry_route_bypasses_packagemaze",
			StatusWarning,
			fmt.Sprintf("%s takes %s from %s, outside Feed %s.", other.file, other.setting, other.source, target.Slug()),
			"Prefer linking that repository to the Feed and removing it here, so every build goes through PackageMaze. Keep it only for an intentional gradual migration.",
		).at(other.file).forFeed(*target))
	}
	for _, repository := range insecure {
		result.add(check(
			"insecure_connection_allowed",
			StatusWarning,
			fmt.Sprintf("%s sets allowInsecureProtocol in %s, so Gradle accepts a plain http address for it.", repository.file, repository.setting),
			"Remove allowInsecureProtocol and use the https address.",
		).at(repository.file).forFeed(*target))
	}
	return result
}

// gradlePropertyChecks reads the committed gradle.properties, which becomes
// project properties such as a repository's <name>Password.
func gradlePropertyChecks(file projectFile) []Check {
	var checks []Check
	at := servertext.Line(file.path)
	for _, line := range strings.Split(file.content, "\n") {
		line = strings.TrimSpace(line)
		separator := strings.IndexAny(line, "=:")
		if separator < 0 || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") {
			continue
		}
		key, value := strings.TrimSpace(line[:separator]), strings.TrimSpace(line[separator+1:])
		switch {
		case containsLiteralTokenSecret(value):
			checks = append(checks, literalTokenCheck(at, servertext.Line(key)))
		case value != "" && gradleSecretProperty.MatchString(key):
			checks = append(checks, committedCredentialCheck(at, servertext.Line(key)))
		}
	}
	return checks
}

func (p *project) gradleScripts() []projectFile {
	var scripts []projectFile
	seen := map[string]bool{}
	add := func(dir string, names ...string) {
		for _, name := range names {
			location := path.Join(dir, name)
			if seen[location] || !fs.ValidPath(location) {
				continue
			}
			seen[location] = true
			if file, outcome := p.read(location); outcome == readOK {
				scripts = append(scripts, file)
			}
		}
	}
	for _, dir := range p.dirs {
		add(dir, "settings.gradle.kts", "settings.gradle", "build.gradle.kts", "build.gradle")
	}
	var included []string
	for _, script := range slices.Clone(scripts) {
		if path.Dir(script.path) != path.Clean(p.dirs[0]) || !strings.HasPrefix(path.Base(script.path), "settings.") {
			continue
		}
		for _, match := range gradleInclude.FindAllStringSubmatch(script.content, -1) {
			for _, name := range gradleString.FindAllStringSubmatch(match[1], -1) {
				included = append(included, path.Join(p.dirs[0], strings.ReplaceAll(strings.Trim(name[1], ":"), ":", "/")))
			}
		}
		if len(included) > maxGradleProjects {
			p.notes = append(p.notes, NotChecked{Check: "file_count", Reason: fmt.Sprintf("%s includes more projects; only the first %d were read.", servertext.Line(script.path), maxGradleProjects)})
			included = included[:maxGradleProjects]
		}
	}
	for _, dir := range included {
		add(dir, "build.gradle.kts", "build.gradle")
	}
	return scripts
}
