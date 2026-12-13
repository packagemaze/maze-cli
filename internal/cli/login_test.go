package cli

import (
	"strings"
	"testing"

	"github.com/packagemaze/maze-cli/internal/login"
)

func TestOrganizationLabelSanitizesControlAndBiDiCharacters(t *testing.T) {
	label := organizationLabel(login.Organization{
		Name: "Acme\x1b[31m\u202e\nforged",
		Slug: "acme",
	})
	if strings.ContainsAny(label, "\x1b\r\n\u202e") {
		t.Fatalf("unsafe characters leaked in organizationLabel: %q", label)
	}
	if !strings.Contains(label, "(acme)") {
		t.Fatalf("expected sanitized slug in label, got %q", label)
	}
}
