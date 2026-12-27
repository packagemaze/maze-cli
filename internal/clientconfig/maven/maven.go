// Package maven configures Maven-repository package clients (Maven and
// Coursier) for a command, with the Feed in place of the repositories they
// know.
package maven

import (
	"errors"
	"net/url"
	"path/filepath"
	"strings"

	"github.com/packagemaze/maze-cli/internal/clientconfig"
	"github.com/packagemaze/maze-cli/internal/mavenrepo"
)

// Invocation is the command the configuration is for.
type Invocation struct {
	// Command is the program and its arguments.
	Command []string
	// LookupEnv reads the environment the command inherits.
	LookupEnv func(name string) (string, bool)
	// MavenVersion reads the version of the Maven a command starts, or
	// returns "" when it cannot tell. It may be nil.
	MavenVersion func(command string) string
}

// Contributor writes Maven's settings and Coursier's files and sets the
// variables that name them. It takes one Feed: Maven's mirror has one address.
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
			checkVersion(invocation),
		); err != nil {
			return clientconfig.Contribution{}, err
		}
		settings, err := request.Files.Write("maven/"+mavenrepo.SettingsFile, []byte(mavenrepo.Settings(repository)))
		if err != nil {
			return clientconfig.Contribution{}, err
		}
		quoted, err := quoteForMaven(settings, filepath.Separator == '\\')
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
		return clientconfig.Contribution{Set: []clientconfig.Var{
			{Name: mavenrepo.MavenArgsEnv, Value: strings.TrimSpace(mavenrepo.MavenArgs(quoted) + " " + inherited)},
			{Name: mavenrepo.CoursierRepositoryEnv, Value: repository},
			{Name: mavenrepo.CoursierCredentialsEnv, Value: fileURL(credentials)},
			{Name: mavenrepo.CoursierMirrorsEnv, Value: mirrors},
		}}, nil
	}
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

// quoteForMaven quotes the settings path for MAVEN_ARGS. mvn.cmd takes a
// quoted path; the mvn shell script splits the value at every space and knows
// no quotes.
func quoteForMaven(path string, windows bool) (string, error) {
	if !strings.ContainsAny(path, " \t\n*?[") {
		return path, nil
	}
	if windows {
		return `"` + path + `"`, nil
	}
	return "", errors.New("Maven cannot read its settings from " + path + " because the path has a space or a wildcard; set TMPDIR to a directory without one")
}

// fileURL is how Coursier tells a file from a credential on every system.
func fileURL(path string) string {
	slashed := filepath.ToSlash(path)
	if !strings.HasPrefix(slashed, "/") {
		slashed = "/" + slashed
	}
	return (&url.URL{Scheme: "file", Path: slashed}).String()
}
