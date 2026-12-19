package dockerbundle

import (
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	parsed, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse URL %q: %v", raw, err)
	}
	return parsed
}

func TestValidateSecretID(t *testing.T) {
	tests := []struct {
		name     string
		protocol string
		input    string
		want     string
		wantErr  bool
	}{
		{name: "default npm", protocol: "npm", input: "", want: "packagemaze_npm"},
		{name: "default pypi", protocol: "PyPI", input: "", want: "packagemaze_pypi"},
		{name: "custom valid suffix", protocol: "npm", input: "packagemaze_npm_prod", want: "packagemaze_npm_prod"},
		{name: "hyphen separator", protocol: "pypi", input: "packagemaze-pypi-app", want: "packagemaze-pypi-app"},
		{name: "rejects wrong protocol", protocol: "npm", input: "packagemaze_pypi", wantErr: true},
		{name: "rejects uppercase", protocol: "npm", input: "packagemaze_npm_PROD", wantErr: true},
		{name: "rejects token segment", protocol: "npm", input: "packagemaze_npm_token", wantErr: true},
		{name: "rejects embedded token segment", protocol: "pypi", input: "packagemaze_pypi_token_1", wantErr: true},
		{name: "rejects shell metacharacters", protocol: "npm", input: "packagemaze_npm;id", wantErr: true},
		{name: "rejects invalid protocol", protocol: "npm/evil", input: "", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ValidateSecretID(tc.protocol, tc.input)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("ValidateSecretID(%q, %q) = %q, want error", tc.protocol, tc.input, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ValidateSecretID(%q, %q) returned error: %v", tc.protocol, tc.input, err)
			}
			if got != tc.want {
				t.Fatalf("ValidateSecretID(%q, %q) = %q, want %q", tc.protocol, tc.input, got, tc.want)
			}
		})
	}
}

func TestValidateToken(t *testing.T) {
	if err := ValidateToken("pm_live_abc123._~+=-"); err != nil {
		t.Fatalf("valid token rejected: %v", err)
	}
	for _, bad := range []string{"", "has space", "has'quote", "has\nnewline", "has$var"} {
		if err := ValidateToken(bad); err == nil {
			t.Fatalf("invalid token %q was accepted", bad)
		}
	}
}

func TestCreateWritesMode0600BundleAndFormatsArgs(t *testing.T) {
	dir := t.TempDir()
	registry := Registry{
		"npm": func(req Request) (string, error) {
			return "TOKEN=" + ShellQuote(req.Token) + "\nID=" + req.SecretID + "\n", nil
		},
	}
	bundle, err := Create(dir, Request{
		Feed: Feed{
			Reference: "acme/npm",
			BaseURL:   mustURL(t, "https://pkg.packagemaze.com/acme/npm/"),
			Protocol:  "npm",
		},
		Token: "pm_secret_123",
	}, registry, nil)
	if err != nil {
		t.Fatalf("Create returned error: %v", err)
	}
	if bundle.SecretID != "packagemaze_npm" {
		t.Fatalf("SecretID = %q, want packagemaze_npm", bundle.SecretID)
	}
	if bundle.FeedBaseURL != "https://pkg.packagemaze.com/acme/npm" {
		t.Fatalf("FeedBaseURL = %q", bundle.FeedBaseURL)
	}
	if !strings.HasPrefix(bundle.SecretPath, dir) {
		t.Fatalf("SecretPath = %q, expected inside %q", bundle.SecretPath, dir)
	}
	if bundle.SecretArgs != "--secret id=packagemaze_npm,src='"+bundle.SecretPath+"'" {
		t.Fatalf("SecretArgs = %q", bundle.SecretArgs)
	}
	if bundle.SecretFiles != "packagemaze_npm="+bundle.SecretPath {
		t.Fatalf("SecretFiles = %q", bundle.SecretFiles)
	}
	content, err := os.ReadFile(bundle.SecretPath)
	if err != nil {
		t.Fatalf("read secret file: %v", err)
	}
	if !strings.Contains(string(content), "TOKEN='pm_secret_123'") {
		t.Fatalf("unexpected bundle content: %q", string(content))
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(bundle.SecretPath)
		if err != nil {
			t.Fatalf("stat secret file: %v", err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("secret file permissions = %04o, want 0600", perm)
		}
	}
}

func TestOSFilesystemRejectsSymlinkDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks require elevated privileges on Windows")
	}
	realDir := t.TempDir()
	linkDir := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatalf("create symlink: %v", err)
	}
	if _, err := OSFilesystem().WriteSecretFile(linkDir, "packagemaze-npm", []byte("x")); err == nil {
		t.Fatal("expected symlink output directory to be rejected")
	}
}

func TestCreateRejectsUnsupportedProtocol(t *testing.T) {
	_, err := Create(t.TempDir(), Request{
		Feed: Feed{
			Reference: "acme/cargo",
			BaseURL:   mustURL(t, "https://pkg.packagemaze.com/acme/cargo"),
			Protocol:  "cargo",
		},
		Token: "pm_secret_123",
	}, Registry{}, nil)
	if err == nil || !strings.Contains(err.Error(), "unsupported Artifact Protocol") {
		t.Fatalf("err = %v, want unsupported Artifact Protocol error", err)
	}
}
