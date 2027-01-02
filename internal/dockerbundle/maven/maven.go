// Package maven renders Docker BuildKit secret bundle scripts for
// Maven-repository PackageMaze Feeds.
package maven

import (
	"fmt"
	"strings"

	"github.com/packagemaze/maze-cli/internal/dockerbundle"
	"github.com/packagemaze/maze-cli/internal/mavenrepo"
)

const (
	configDirVar = "PACKAGEMAZE_MAVEN_CONFIG_DIR"
	// sbtPrefix keeps sbt's files apart from Coursier's in the one directory.
	sbtPrefix = "sbt-"
)

// Render builds a POSIX sh script that writes the files of Maven, Gradle,
// Coursier, and sbt to a temporary directory only its owner can open, exports the variables
// that name them, and removes the directory when the Dockerfile RUN shell
// exits. It stops before that when the image's MAVEN_ARGS turns off Maven's
// certificate check or names other settings.
func Render(req dockerbundle.Request) (string, error) {
	repository, err := mavenrepo.RepositoryURL(req.Feed.BaseURL)
	if err != nil {
		return "", err
	}
	path := func(name string) string { return `"$` + configDirVar + `/` + name + `"` }
	var b strings.Builder
	b.WriteString(`case "${MAVEN_ARGS:-}" in
  *securityMode*=insecure* | *maven.wagon.http.ssl.*)
    echo "MAVEN_ARGS changes Maven's check of the server's certificate; remove that setting" >&2
    return 1
    ;;
esac
`)
	b.WriteString(`case "$(printf ' %s ' "${MAVEN_ARGS:-}" | tr '\t\n' '  ')" in
  *" -is "* | *" -is="* | *" -ps "* | *" -ps="* | *" -in"* | *" --in"* | *" -project-"* | *" --project-"* | *maven.project.settings*)
    echo "MAVEN_ARGS gives Maven other settings than the Feed's; remove that option" >&2
    return 1
    ;;
esac
`)
	b.WriteString(dockerbundle.CleanupPreamble(configDirVar))
	b.WriteString("(\n  umask 077\n")
	for _, file := range [][2]string{
		{mavenrepo.SettingsFile, mavenrepo.Settings(repository)},
		{mavenrepo.EmptySettingsFile, mavenrepo.EmptySettings},
		{mavenrepo.CoursierCredentialsFile, mavenrepo.CoursierCredentials(req.Feed.BaseURL, req.Token)},
		{mavenrepo.CoursierMirrorsFile, mavenrepo.CoursierMirrors(repository)},
		{mavenrepo.GradleInitScriptFile, mavenrepo.GradleInitScript(repository)},
		{sbtPrefix + mavenrepo.SbtRepositoriesFile, mavenrepo.SbtRepositories(repository)},
		{sbtPrefix + mavenrepo.SbtCredentialsFile, mavenrepo.SbtCredentials(req.Feed.BaseURL, req.Token)},
	} {
		fmt.Fprintf(&b, "  printf '%%s' %s > %s\n", dockerbundle.ShellQuote(file[1]), path(file[0]))
	}
	b.WriteString(")\n")
	fmt.Fprintf(&b, "export %s=%s\n", mavenrepo.TokenEnv, dockerbundle.ShellQuote(req.Token))
	fmt.Fprintf(&b, "export %s=\"%s${MAVEN_ARGS:+ $MAVEN_ARGS}\"\n", mavenrepo.MavenArgsEnv, mavenrepo.MavenArgs("$"+configDirVar+"/"+mavenrepo.SettingsFile, "$"+configDirVar+"/"+mavenrepo.EmptySettingsFile, req.Feed.BaseURL))
	fmt.Fprintf(&b, "export %s=%s\n", mavenrepo.CoursierRepositoryEnv, dockerbundle.ShellQuote(repository))
	// Coursier also takes file:, but reads that as a URL: a directory with a
	// blank or a % in its name would need escaping, which a path does not.
	fmt.Fprintf(&b, "export %s=%s\n", mavenrepo.CoursierCredentialsEnv, path(mavenrepo.CoursierCredentialsFile))
	fmt.Fprintf(&b, "export %s=%s\n", mavenrepo.CoursierMirrorsEnv, path(mavenrepo.CoursierMirrorsFile))
	fmt.Fprintf(&b, "export %s=%s\n", mavenrepo.GradleInitScriptEnv, path(mavenrepo.GradleInitScriptFile))
	fmt.Fprintf(&b, "export %s=\"${SBT_OPTS:+$SBT_OPTS }%s\"\n", mavenrepo.SbtOptsEnv, mavenrepo.SbtOpts("$"+configDirVar+"/"+sbtPrefix+mavenrepo.SbtRepositoriesFile))
	fmt.Fprintf(&b, "export %s=%s\n", mavenrepo.SbtCredentialsEnv, path(sbtPrefix+mavenrepo.SbtCredentialsFile))
	return b.String(), nil
}
