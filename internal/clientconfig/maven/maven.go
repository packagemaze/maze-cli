// Package maven configures Maven-repository package clients (Maven, Gradle,
// Coursier, and sbt) for a command, with the Feed in place of the repositories they
// know.
package maven

import (
	"errors"
	"net/url"
	"path/filepath"
	"slices"
	"strings"

	"github.com/packagemaze/maze-cli/internal/clientconfig"
	"github.com/packagemaze/maze-cli/internal/mavenrepo"
)

// Invocation is the command the configuration is for.
type Invocation struct {
	// Command is the program and its arguments.
	Command []string
	// Purpose is the purpose the Token was requested for.
	Purpose string
	// LookupEnv reads the environment the command inherits.
	LookupEnv func(name string) (string, bool)
	// MavenVersion reads the version of the Maven a command starts, or
	// returns "" when it cannot tell. It may be nil.
	MavenVersion func(command string) string
	// FileExists looks in the command's working directory. It may be nil.
	FileExists func(name string) bool
}

// Contributor writes each client's files and sets the variables that name them.
// Gradle has no such variable: its init script goes into the arguments of a
// Gradle command. It takes one Feed: Maven's mirror has one address.
func Contributor(invocation Invocation) clientconfig.Contributor {
	return func(request clientconfig.Request) (clientconfig.Contribution, error) {
		if len(request.Feeds) != 1 {
			return clientconfig.Contribution{}, errors.New("Maven can use one Maven Feed at a time; pass a single Maven --feed")
		}
		feedURL := request.Feeds[0].BaseURL
		repository, err := mavenrepo.RepositoryURL(feedURL)
		if err != nil {
			return clientconfig.Contribution{}, err
		}
		inherited, _ := invocation.LookupEnv(mavenrepo.MavenArgsEnv)
		if err := errors.Join(
			mavenrepo.RefuseInsecure("the command", invocation.Command...),
			mavenrepo.RefuseInsecure(mavenrepo.MavenArgsEnv, inherited),
			mavenrepo.RefuseOtherSettings("the command", invocation.Command...),
			mavenrepo.RefuseOtherSettings(mavenrepo.MavenArgsEnv, "mvn", inherited),
			checkVersion(invocation),
		); err != nil {
			return clientconfig.Contribution{}, err
		}
		settings, err := request.Files.Write("maven/"+mavenrepo.SettingsFile, []byte(mavenrepo.Settings(repository)))
		if err != nil {
			return clientconfig.Contribution{}, err
		}
		quoted, err := quoteForScript(settings, filepath.Separator == '\\')
		if err != nil {
			return clientconfig.Contribution{}, err
		}
		empty, err := request.Files.Write("maven/"+mavenrepo.EmptySettingsFile, []byte(mavenrepo.EmptySettings))
		if err != nil {
			return clientconfig.Contribution{}, err
		}
		quotedEmpty, err := quoteForScript(empty, filepath.Separator == '\\')
		if err != nil {
			return clientconfig.Contribution{}, err
		}
		credentials, err := request.Files.Write("coursier/"+mavenrepo.CoursierCredentialsFile, []byte(mavenrepo.CoursierCredentials(feedURL, request.Token)))
		if err != nil {
			return clientconfig.Contribution{}, err
		}
		mirrors, err := request.Files.Write("coursier/"+mavenrepo.CoursierMirrorsFile, []byte(mavenrepo.CoursierMirrors(repository)))
		if err != nil {
			return clientconfig.Contribution{}, err
		}
		initScript, err := request.Files.Write("gradle/"+mavenrepo.GradleInitScriptFile, []byte(mavenrepo.GradleInitScript(repository)))
		if err != nil {
			return clientconfig.Contribution{}, err
		}
		sbtRepositories, err := request.Files.Write("sbt/"+mavenrepo.SbtRepositoriesFile, []byte(mavenrepo.SbtRepositories(repository)))
		if err != nil {
			return clientconfig.Contribution{}, err
		}
		sbtCredentials, err := request.Files.Write("sbt/"+mavenrepo.SbtCredentialsFile, []byte(mavenrepo.SbtCredentials(feedURL, request.Token)))
		if err != nil {
			return clientconfig.Contribution{}, err
		}
		quotedRepositories, err := quoteForScript(sbtRepositories, filepath.Separator == '\\')
		if err != nil {
			return clientconfig.Contribution{}, err
		}
		inheritedSbtOpts, _ := invocation.LookupEnv(mavenrepo.SbtOptsEnv)
		arguments, notices := gradle(invocation, initScript, request.Feeds[0].Reference)
		notices = append(notices, publishNotice(invocation)...)
		return clientconfig.Contribution{Arguments: arguments, Notices: notices, Set: []clientconfig.Var{
			{Name: mavenrepo.MavenArgsEnv, Value: strings.TrimSpace(mavenrepo.MavenArgs(quoted, quotedEmpty) + " " + inherited)},
			{Name: mavenrepo.CoursierRepositoryEnv, Value: repository},
			{Name: mavenrepo.CoursierCredentialsEnv, Value: fileURL(credentials)},
			{Name: mavenrepo.CoursierMirrorsEnv, Value: mirrors},
			{Name: mavenrepo.GradleInitScriptEnv, Value: initScript},
			{Name: mavenrepo.SbtOptsEnv, Value: strings.TrimSpace(inheritedSbtOpts + " " + mavenrepo.SbtOpts(quotedRepositories))},
			{Name: mavenrepo.SbtCredentialsEnv, Value: sbtCredentials},
		}}, nil
	}
}

// gradleFiles mark a directory as a Gradle build.
var gradleFiles = []string{"gradlew", "settings.gradle", "settings.gradle.kts", "build.gradle", "build.gradle.kts"}

// gradle returns the arguments that give the init script to a Gradle command.
// For another command in a Gradle build it returns a notice instead: a Gradle
// that the command starts would not use the Feed, and would not say so.
func gradle(invocation Invocation, initScript string, feed string) (arguments []string, notices []string) {
	if len(invocation.Command) == 0 {
		return nil, nil
	}
	switch commandName(invocation.Command[0]) {
	case "gradle", "gradlew":
		return []string{"--init-script", initScript}, nil
	case "mvn", "mvnw":
		return nil, nil
	}
	if invocation.FileExists != nil && slices.ContainsFunc(gradleFiles, invocation.FileExists) {
		notices = []string{`Gradle calls inside this command need --init-script "$` + mavenrepo.GradleInitScriptEnv + `" to use Feed ` + feed + "."}
	}
	return nil, notices
}

// publishNotice says that a Maven or Gradle command cannot download with a
// publish Token. sbt gets none: its publish step runs this way after a compile
// step, and the two cannot be told apart.
func publishNotice(invocation Invocation) []string {
	if invocation.Purpose != "publish" || len(invocation.Command) == 0 {
		return nil
	}
	client := map[string]string{"mvn": "Maven", "mvnw": "Maven", "gradle": "Gradle", "gradlew": "Gradle"}[commandName(invocation.Command[0])]
	if client == "" {
		return nil
	}
	return []string{"a Token with --purpose publish cannot download packages, so " + client + " stops if a plugin or dependency is missing. To download and publish in one command, use --purpose install and put the publish Token in " + mavenrepo.PublishTokenEnv + "."}
}

func checkVersion(invocation Invocation) error {
	if invocation.MavenVersion == nil || len(invocation.Command) == 0 {
		return nil
	}
	if _, isMaven := mavenCommand(invocation.Command[0]); !isMaven {
		return nil
	}
	return mavenrepo.CheckMavenVersion(invocation.MavenVersion(invocation.Command[0]))
}

// quoteForScript quotes a path for MAVEN_ARGS and SBT_OPTS. The clients'
// Windows scripts take a quoted path; their shell scripts split the value at
// every space and know no quotes.
func quoteForScript(path string, windows bool) (string, error) {
	if !strings.ContainsAny(path, " \t\n*?[") {
		return path, nil
	}
	if windows {
		return `"` + path + `"`, nil
	}
	return "", errors.New("Maven and sbt cannot read a file at " + path + " because the path has a space or a wildcard; the temporary directory comes from TMPDIR, so set that to a directory without one")
}

// fileURL is how Coursier tells a file from a credential on every system.
func fileURL(path string) string {
	slashed := filepath.ToSlash(path)
	if !strings.HasPrefix(slashed, "/") {
		slashed = "/" + slashed
	}
	return (&url.URL{Scheme: "file", Path: slashed}).String()
}
