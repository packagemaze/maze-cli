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

func TestGroovyStringCannotBeLeft(t *testing.T) {
	if got := groovyString(`a'b\c${d}` + "\n"); got != `'a\'b\\c${d}\n'` {
		t.Errorf("literal = %s", got)
	}
}
