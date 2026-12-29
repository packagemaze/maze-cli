package mavenrepo

import "net/url"

const (
	SbtOptsEnv          = "SBT_OPTS"
	SbtCredentialsEnv   = "SBT_CREDENTIALS"
	SbtRepositoriesFile = "repositories"
	SbtCredentialsFile  = "credentials"

	// realm is what the Feed's challenge names. sbt compares it.
	realm = "PackageMaze"
)

// SbtRepositories is sbt's repository list. The Feed is its only remote entry.
// local is the folder on this computer that publishLocal writes to.
func SbtRepositories(repository string) string {
	return "[repositories]\n  local\n  " + repositoryID + ": " + repository + "\n"
}

// SbtCredentials is sbt's credentials file. sbt reads no credential from a
// variable, so the file holds the Token and must be readable by its owner only.
func SbtCredentials(feedURL *url.URL, token string) string {
	return properties([][2]string{
		{"realm", realm},
		{"host", feedURL.Hostname()},
		{"user", username},
		{"password", token},
	})
}

// SbtOpts makes sbt use the repository list in place of its own repositories
// and of the project's resolvers. It goes after the inherited options, because
// Java takes the last value of a property.
func SbtOpts(repositoriesPath string) string {
	return "-Dsbt.override.build.repos=true -Dsbt.repository.config=" + repositoriesPath
}
