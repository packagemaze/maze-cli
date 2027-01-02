package mavenrepo

import (
	"net/url"
	"strings"
)

const (
	// GradleInitScriptEnv names the init script for a Gradle that another
	// program starts. Gradle has no variable of its own that loads one.
	GradleInitScriptEnv  = "MAZE_GRADLE_INIT_SCRIPT"
	GradleInitScriptFile = "init.gradle"
)

// GradleInitScript sends every Maven repository of a build to the Feed by
// changing its address in place. Adding or removing repositories would not do:
// a build may forbid the first, and an exclusiveContent rule for a removed
// repository would hide its packages in the Feed too. Publishing repositories
// are not touched. An Ivy repository cannot be a Feed, so it stays, without the
// Token, and the script names its host. Over HTTPS, it also enables pre-emptive
// Basic Auth on the redirected Maven repository so Gradle sends the Token on
// the first request instead of waiting for a 401 challenge.
func GradleInitScript(repository string) string {
	preemptiveAuth := ""
	if isHTTPS(repository) {
		preemptiveAuth = "\n      repository.authentication.clear()\n      repository.authentication { basic(BasicAuthentication) }"
	}
	return strings.NewReplacer(
		"@FEED@", groovyString(repository),
		"@USERNAME@", groovyString(username),
		"@TOKEN_ENV@", groovyString(TokenEnv),
		"@PREEMPTIVE_AUTH@", preemptiveAuth,
	).Replace(gradleInitScript)
}

func isHTTPS(raw string) bool {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	return err == nil && strings.EqualFold(parsed.Scheme, "https")
}

const gradleInitScript = `def feed = new URI(@FEED@)
def token = System.getenv(@TOKEN_ENV@)
def named = [] as Set
def isLocal = { address -> address == null || address.scheme == 'file' }
def useFeed = { repositories ->
  repositories.configureEach { repository ->
    if (repository instanceof MavenArtifactRepository && !isLocal(repository.url)) {
      repository.url = feed
      repository.artifactUrls = []
      repository.allowInsecureProtocol = feed.scheme == 'http'
      try {
        repository.credentials(PasswordCredentials) {
          it.username = @USERNAME@
          it.password = token
        }
      } catch (IllegalArgumentException ignored) {
        throw new GradleException("maze: the repository '${repository.name}' signs in with an HTTP header, so it cannot use the Feed. Remove its credentials for this build.")
      }@PREEMPTIVE_AUTH@
    } else if (repository instanceof IvyArtifactRepository && !isLocal(repository.url) && named.add(repository.url.host)) {
      System.err.println("maze: Gradle asks ${repository.url.host} directly, not the Feed, because it is an Ivy repository.")
    }
  }
}
gradle.beforeSettings { settings ->
  useFeed(settings.buildscript.repositories)
  useFeed(settings.pluginManagement.repositories)
  useFeed(settings.dependencyResolutionManagement.repositories)
}
gradle.beforeProject { project ->
  useFeed(project.buildscript.repositories)
  useFeed(project.repositories)
}
`

// groovyString writes a Groovy string literal without interpolation.
func groovyString(value string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`, "\n", `\n`, "\r", `\r`).Replace(value) + "'"
}
