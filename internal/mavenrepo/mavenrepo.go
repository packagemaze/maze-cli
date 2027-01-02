// Package mavenrepo describes a PackageMaze Feed to Maven-repository package
// clients: Maven 3.9 or later, Gradle, Coursier, and sbt. It is what maze auth exec and maze
// auth docker-bundle share, so both configure the clients the same way.
//
// Facts about the clients that shape the configuration:
//
//   - Maven reads MAVEN_ARGS, from 3.9, before the command line, and takes the
//     first -s it sees. A settings file named there wins over the user's, the
//     project's, and one on the command line. Merged settings would not do: a
//     mirror of the user's own would win.
//   - A settings file expands ${env.NAME}, so it refers to the Token and never
//     holds it.
//   - Coursier has no such reference. It takes a credential in a variable or a
//     file; only the file can say https-only, which keeps the Token off plain
//     http.
package mavenrepo

import (
	"encoding/xml"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode/utf16"

	"github.com/packagemaze/maze-cli/internal/endpoint"
)

const (
	// TokenEnv is the variable the Maven settings refer to.
	TokenEnv = endpoint.DefaultTokenEnv
	// PublishTokenEnv is where the person puts a second Token, for publishing.
	// One command downloads and publishes, and no Token may do both. maze only
	// refers to the variable.
	PublishTokenEnv = "MAZE_PUBLISH_TOKEN"

	MavenArgsEnv           = "MAVEN_ARGS"
	CoursierRepositoryEnv  = "COURSIER_REPOSITORIES"
	CoursierCredentialsEnv = "COURSIER_CREDENTIALS"
	CoursierMirrorsEnv     = "COURSIER_MIRRORS"

	SettingsFile            = "settings.xml"
	EmptySettingsFile       = "empty-settings.xml"
	CoursierCredentialsFile = "credentials.properties"
	CoursierMirrorsFile     = "mirror.properties"

	repositoryID = "packagemaze"
	// publishID is the repository ID of a deployment to the Feed.
	publishID = "packagemaze-publish"
	username  = "__token__"
)

// centralURLs are the addresses clients know Maven Central by.
var centralURLs = []string{"https://repo1.maven.org/maven2", "https://repo.maven.apache.org/maven2"}

// RepositoryURL is the Feed's Maven repository, for reading and publishing. A
// Feed URL of another shape than https://<host>/<organization>/<feed> is
// refused rather than guessed at.
func RepositoryURL(feedURL *url.URL) (string, error) {
	repository := strings.TrimRight(feedURL.String(), "/")
	if _, _, ok := endpoint.SplitFeedSlug(strings.Trim(feedURL.Path, "/")); !ok {
		return "", fmt.Errorf("PackageMaze returned %s, which is not a Maven Feed URL of the form https://<host>/<organization>/<feed>", repository)
	}
	return repository, nil
}

// Settings is Maven's settings file. The mirror sends every repository a
// project, a plugin, or Maven itself names to the Feed, with the first server
// entry. The second is for a deployment, whose repository has its ID.
func Settings(repository string) string {
	var address strings.Builder
	// A strings.Builder does not fail to write.
	_ = xml.EscapeText(&address, []byte(repository))
	return `<?xml version="1.0" encoding="UTF-8"?>
<settings xmlns="http://maven.apache.org/SETTINGS/1.0.0">
  <mirrors>
    <mirror>
      <id>` + repositoryID + `</id>
      <mirrorOf>*</mirrorOf>
      <url>` + address.String() + `</url>
    </mirror>
  </mirrors>
  <servers>
    <server>
      <id>` + repositoryID + `</id>
      <username>` + username + `</username>
      <password>${env.` + TokenEnv + `}</password>
    </server>
    <server>
      <id>` + publishID + `</id>
      <username>` + username + `</username>
      <password>${env.` + PublishTokenEnv + `}</password>
    </server>
  </servers>
</settings>
`
}

// EmptySettings takes the place of the settings of the Maven installation and,
// in Maven 4, of the project. Maven merges those with the user's settings and
// prefers a mirror that names a repository's exact ID over a mirror of every
// repository, so one for central in either file would win over the Feed.
const EmptySettings = `<?xml version="1.0" encoding="UTF-8"?>
<settings/>
`

// tlsPins hold Maven's check of the server's certificate on. Without them
// MAVEN_OPTS or a file under .mvn could turn it off. Each version has its own
// name for the switch, and each also takes it with a repository ID at the end,
// which wins over the plain name. The transport is pinned because Maven 4's
// wagon transport reads its own switch from MAVEN_OPTS all the same.
var tlsPins = []string{
	// Maven 3.9 reads these two.
	"-Daether.connector.https.securityMode=default",
	"-Daether.connector.https.securityMode." + repositoryID + "=default",
	// Maven 4 reads these two.
	"-Daether.transport.https.securityMode=default",
	"-Daether.transport.https.securityMode." + repositoryID + "=default",
	// The wagon transport reads this one in both.
	"-Dmaven.wagon.http.ssl.insecure=false",
	"-Dmaven.resolver.transport=auto",
}

// preemptiveAuthPins enable pre-emptive Basic Auth strictly for the Feed's own
// server ID over HTTPS, avoiding a 401 challenge roundtrip without affecting
// any other repository in the build.
var preemptiveAuthPins = []string{
	// Maven 3.9 reads this one.
	"-Daether.connector.http.preemptiveAuth." + repositoryID + "=true",
	// Maven 4 reads this one.
	"-Daether.transport.http.preemptiveAuth." + repositoryID + "=true",
}

// MavenArgs is the value of MAVEN_ARGS that makes Maven read settingsPath and
// no other settings. Both paths are already quoted for the shell that expands
// them. Maven 3.9 ignores maven.project.settings, and has no such file. When
// feedURL uses HTTPS, it also enables pre-emptive Basic Auth for the Feed's
// server ID. The inherited value goes after it.
func MavenArgs(settingsPath string, emptyPath string, feedURL *url.URL) string {
	args := "-s " + settingsPath + " -gs " + emptyPath + " -Dmaven.project.settings=" + emptyPath + " " + strings.Join(tlsPins, " ")
	if feedURL != nil && strings.EqualFold(feedURL.Scheme, "https") {
		args += " " + strings.Join(preemptiveAuthPins, " ")
	}
	return args
}

// insecureSwitch matches a -D or --define of a property that turns off part of
// Maven's certificate check, for Maven 3 and 4. The names are not matched
// after a letter, so a -D inside another word does not count.
var insecureSwitch = regexp.MustCompile(`(?:^|[^A-Za-z0-9])(?:-D|--define[= ])[\s"']*(` +
	`aether\.(?:connector|transport)\.https\.securityMode(?:\.[^\s=]+)?=["']?insecure` +
	`|maven\.wagon\.http\.ssl\.(?:insecure|allowall|ignore\.validity\.dates)(?:=["']?true|["']?(?:\s|$)))`)

// RefuseInsecure refuses arguments that turn off Maven's certificate check:
// they come after MAVEN_ARGS and win over what it pins. It reads them as one
// text, so it also finds a switch inside a command given to a shell.
func RefuseInsecure(where string, arguments ...string) error {
	found := insecureSwitch.FindStringSubmatch(strings.Join(arguments, " "))
	if found == nil {
		return nil
	}
	name, _, _ := strings.Cut(found[1], "=")
	return fmt.Errorf("%s sets %s, which turns off Maven's check of the server's certificate: the Token could go to a server that only pretends to be the Feed. Remove it", where, strings.Trim(name, " \t\r\n\"'"))
}

// RefuseOtherSettings refuses the Maven 4 options that name an installation's or
// a project's settings: they win over MAVEN_ARGS, and a mirror in such a file
// can win over the Feed. When the command is mvn, every argument is Maven's.
// Otherwise it looks at the options of every mvn in the arguments, so it also
// finds one inside a command given to a shell.
func RefuseOtherSettings(command ...string) error {
	const where = "the command"
	if len(command) == 0 {
		return nil
	}
	if isMavenCommand(command[0]) {
		return refuseSettingsOptions(where, command[1:])
	}
	parts := strings.FieldsFunc(strings.Join(command, " "), func(char rune) bool { return strings.ContainsRune(";&|\n", char) })
	for _, part := range parts {
		words := strings.Fields(part)
		for index, word := range words {
			words[index] = strings.Trim(word, "\"'`()$")
		}
		if maven := slices.IndexFunc(words, isMavenCommand); maven >= 0 {
			if err := refuseSettingsOptions(where, words[maven+1:]); err != nil {
				return err
			}
		}
	}
	return nil
}

// RefuseOtherSettingsInArgs does the same for a value of MAVEN_ARGS. All of it
// is arguments of Maven, which a shell splits at blanks and nowhere else. On
// Windows, mvn.cmd also takes them in quotes.
func RefuseOtherSettingsInArgs(value string) error {
	arguments := strings.Fields(value)
	for index, argument := range arguments {
		arguments[index] = strings.Trim(argument, `"`)
	}
	return refuseSettingsOptions(MavenArgsEnv, arguments)
}

func refuseSettingsOptions(where string, arguments []string) error {
	define := false
	for _, argument := range arguments {
		if option := settingsOption(argument, define); option != "" {
			return fmt.Errorf("%s has %s, which gives Maven other settings than the Feed's: packages could come from another server. Remove it", where, option)
		}
		define = argument == "-D" || argument == "--define"
	}
	return nil
}

func isMavenCommand(word string) bool {
	name := strings.ToLower(word[strings.LastIndexAny(word, `/\`)+1:])
	name = strings.TrimSuffix(name, ".cmd")
	return name == "mvn" || name == "mvnw"
}

// settingsOption returns the option if it names a settings file for Maven 4.
// Maven takes a long option with one dash or two, and any beginning of its name
// that fits no other option. defined says that the word before was -D.
func settingsOption(word string, defined bool) string {
	name, _, _ := strings.Cut(word, "=")
	property := strings.TrimPrefix(strings.TrimPrefix(name, "--define"), "-D")
	if property == "maven.project.settings" && (defined || property != name) {
		return "-D" + property
	}
	if name == "-is" || name == "-ps" {
		return name
	}
	long := strings.TrimPrefix(strings.TrimPrefix(name, "-"), "-")
	if long != name && (len(long) >= len("in") && strings.HasPrefix("install-settings", long) ||
		len(long) >= len("project-") && strings.HasPrefix("project-settings", long)) {
		return name
	}
	return ""
}

// CheckMavenVersion refuses a Maven that does not read MAVEN_ARGS. It would
// ignore the Feed and use Maven Central. An empty or unreadable version passes.
func CheckMavenVersion(version string) error {
	var major, minor int
	if _, err := fmt.Sscanf(version, "%d.%d", &major, &minor); err != nil {
		return nil
	}
	if major > 3 || major == 3 && minor >= 9 {
		return nil
	}
	return errors.New("Maven " + version + " does not read MAVEN_ARGS and would not use the Feed; use Maven 3.9 or later")
}

// CoursierCredentials is Coursier's credentials file. It holds the Token, so
// it must be readable by its owner only.
func CoursierCredentials(feedURL *url.URL, token string) string {
	// Plain http is only ever a local test server's.
	httpsOnly := "true"
	if feedURL.Scheme == "http" {
		httpsOnly = "false"
	}
	return properties([][2]string{
		{repositoryID + ".host", feedURL.Hostname()},
		{repositoryID + ".username", username},
		{repositoryID + ".password", token},
		{repositoryID + ".https-only", httpsOnly},
	})
}

// CoursierMirrors is Coursier's mirror file. COURSIER_REPOSITORIES replaces
// the default repositories; this also covers a tool or a command that names
// Maven Central itself. It takes the place of the user's file, which could send
// the Feed's address elsewhere.
func CoursierMirrors(repository string) string {
	return properties([][2]string{
		{repositoryID + ".from", strings.Join(centralURLs, ";")},
		{repositoryID + ".to", repository},
	})
}

// properties writes a Java properties file. Everything a value could use to
// end its line or start an escape is escaped.
func properties(entries [][2]string) string {
	var out strings.Builder
	for _, entry := range entries {
		out.WriteString(entry[0] + "=")
		for index, char := range entry[1] {
			switch {
			case char == '\\' || char == ' ' && index == 0:
				out.WriteString(`\` + string(char))
			case char < ' ' || char > '~':
				for _, unit := range utf16.Encode([]rune{char}) {
					fmt.Fprintf(&out, `\u%04x`, unit)
				}
			default:
				out.WriteRune(char)
			}
		}
		out.WriteByte('\n')
	}
	return out.String()
}
