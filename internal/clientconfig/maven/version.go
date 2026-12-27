package maven

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

var (
	coreJar         = regexp.MustCompile(`^maven-core-(\d+\.\d+[^/\\]*)\.jar$`)
	distributionURL = regexp.MustCompile(`(?m)^\s*distributionUrl\s*[=:].*apache-maven-(\d+\.\d+[^/\\]*?)-bin\.`)
)

// mavenCommand says whether a command is Maven, and whether it is the wrapper
// script of a project.
func mavenCommand(command string) (wrapper bool, isMaven bool) {
	name := commandName(command)
	return name == "mvnw", name == "mvn" || name == "mvnw"
}

// commandName is a command without its directory and its Windows extension.
func commandName(command string) string {
	name := strings.ToLower(filepath.Base(command))
	for _, extension := range []string{".cmd", ".bat"} {
		name = strings.TrimSuffix(name, extension)
	}
	return name
}

// InstalledVersion reads the version of the Maven a command starts from its
// files, without running it: the name of maven-core's archive, or the address
// the wrapper downloads Maven from. It returns "" when they do not tell.
func InstalledVersion(command string) string {
	wrapper, _ := mavenCommand(command)
	path, err := exec.LookPath(command)
	if err != nil {
		return ""
	}
	if wrapper {
		content, err := os.ReadFile(filepath.Join(filepath.Dir(path), ".mvn", "wrapper", "maven-wrapper.properties"))
		if err != nil {
			return ""
		}
		return firstGroup(distributionURL, string(content))
	}
	if path, err = filepath.EvalSymlinks(path); err != nil {
		return ""
	}
	entries, err := os.ReadDir(filepath.Join(filepath.Dir(path), "..", "lib"))
	if err != nil {
		return ""
	}
	for _, entry := range entries {
		if version := firstGroup(coreJar, entry.Name()); version != "" {
			return version
		}
	}
	return ""
}

func firstGroup(pattern *regexp.Regexp, text string) string {
	if found := pattern.FindStringSubmatch(text); found != nil {
		return found[1]
	}
	return ""
}
