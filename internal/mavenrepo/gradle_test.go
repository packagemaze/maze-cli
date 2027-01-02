package mavenrepo

import (
	"strings"
	"testing"
)

func TestGradleInitScriptHasNoPlaceholderAndRefersToTheToken(t *testing.T) {
	script := GradleInitScript("https://pkg.packagemaze.com/acme/jvm")
	for _, want := range []string{
		"new URI('https://pkg.packagemaze.com/acme/jvm')",
		"System.getenv('MAZE_TOKEN')",
		"it.username = '__token__'",
		"repository.authentication.clear()",
		"repository.authentication { basic(BasicAuthentication) }",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("the script is missing %s", want)
		}
	}
	if strings.Contains(script, "@") {
		t.Errorf("a placeholder is left:\n%s", script)
	}
	if strings.Contains(script, "publishing") {
		t.Error("the script touches publishing repositories")
	}
}

func TestGradleInitScriptEnablesPreemptiveBasicAuthOnlyOverHTTPS(t *testing.T) {
	for _, raw := range []string{
		"http://pkg.packagemaze.com/acme/jvm",
		"http://127.0.0.1:8787/acme/jvm",
		"http://localhost:8787/acme/jvm",
	} {
		script := GradleInitScript(raw)
		if strings.Contains(script, "BasicAuthentication") || strings.Contains(script, "repository.authentication") {
			t.Errorf("non-HTTPS Feed %s unexpectedly enabled pre-emptive Basic Auth:\n%s", raw, script)
		}
		if strings.Contains(script, "@") {
			t.Errorf("non-HTTPS Feed %s left a placeholder:\n%s", raw, script)
		}
	}
}

func TestGradleInitScriptIsolatesCredentialsAndPreemptiveAuthToRedirectedMavenRepos(t *testing.T) {
	script := GradleInitScript("https://pkg.packagemaze.com/acme/jvm")
	mavenBranch, ivyBranch, found := strings.Cut(script, "} else if (repository instanceof IvyArtifactRepository")
	if !found {
		t.Fatalf("missing IvyArtifactRepository branch:\n%s", script)
	}
	// Credentials and pre-emptive Basic Auth appear only inside the remote
	// MavenArtifactRepository branch after repository.url = feed.
	if !strings.Contains(mavenBranch, "repository.url = feed") ||
		!strings.Contains(mavenBranch, "repository.authentication { basic(BasicAuthentication) }") {
		t.Errorf("Maven branch missing redirect or pre-emptive auth:\n%s", mavenBranch)
	}
	if strings.Contains(ivyBranch, "credentials") || strings.Contains(ivyBranch, "BasicAuthentication") || strings.Contains(ivyBranch, "token") {
		t.Errorf("Ivy / non-Maven branch unexpectedly references credentials or auth:\n%s", ivyBranch)
	}
}

func TestGroovyStringCannotBeLeft(t *testing.T) {
	if got := groovyString(`a'b\c${d}` + "\n"); got != `'a\'b\\c${d}\n'` {
		t.Errorf("literal = %s", got)
	}
}
