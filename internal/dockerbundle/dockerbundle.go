// Package dockerbundle creates private Docker BuildKit secret bundle scripts
// for PackageMaze Feeds. Concrete Artifact Protocol renderers live in sibling
// subpackages and are selected by Registry at the composition root.
package dockerbundle

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Feed identifies the single PackageMaze Feed a Docker BuildKit bundle serves.
type Feed struct {
	Reference string
	BaseURL   *url.URL
	Protocol  string
}

// Request carries the validated inputs needed to render one bundle script.
type Request struct {
	Feed     Feed
	Token    string
	SecretID string
}

// Bundle describes the written secret file and its non-secret metadata.
type Bundle struct {
	SecretID         string
	SecretPath       string
	SecretArgs       string
	SecretFiles      string
	Feed             string
	FeedBaseURL      string
	ArtifactProtocol string
	ExpiresAt        time.Time
	BuildNumber      int64
	BuildURL         string
}

// Renderer formats a POSIX sh BuildKit secret script for one Artifact Protocol.
type Renderer func(Request) (string, error)

// Registry maps normalized Artifact Protocol identifiers to bundle renderers.
type Registry map[string]Renderer

// Filesystem writes private bundle files with mode 0600.
type Filesystem interface {
	WriteSecretFile(dir string, prefix string, content []byte) (string, error)
}

var (
	tokenCharsetPattern = regexp.MustCompile(`^[A-Za-z0-9._~+=-]+$`)
	protocolPattern     = regexp.MustCompile(`^[a-z][a-z0-9]*$`)
	tokenSegmentPattern = regexp.MustCompile(`(^|[_.-])token([_.-]|$)`)
)

// ValidateToken verifies that a Token Secret contains only URL- and shell-safe
// characters before writing it into a BuildKit secret bundle.
func ValidateToken(token string) error {
	if token == "" || !tokenCharsetPattern.MatchString(token) {
		return errors.New("PackageMaze Token contains characters that cannot be placed in a Docker secret bundle")
	}
	return nil
}

// ValidateSecretID validates a BuildKit secret ID for the given protocol,
// defaulting to packagemaze_<protocol> when requested is empty.
func ValidateSecretID(protocol string, requested string) (string, error) {
	normProto := strings.ToLower(strings.TrimSpace(protocol))
	if !protocolPattern.MatchString(normProto) {
		return "", fmt.Errorf("unsupported Artifact Protocol %q for Docker secret bundle", protocol)
	}
	id := strings.TrimSpace(requested)
	if id == "" {
		return "packagemaze_" + normProto, nil
	}
	pattern := regexp.MustCompile(`^packagemaze[_-]` + normProto + `([_.-][a-z0-9]+)*$`)
	if !pattern.MatchString(id) {
		return "", fmt.Errorf("Docker %s secret-id must be packagemaze_%s or a lowercase packagemaze_%s-prefixed id", normProto, normProto, normProto)
	}
	if tokenSegmentPattern.MatchString(strings.ToLower(id)) {
		return "", fmt.Errorf("Docker %s secret-id must not include a token segment; use a bundle id such as packagemaze_%s", normProto, normProto)
	}
	return id, nil
}

// ShellQuote wraps value in POSIX single quotes.
func ShellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'"
}

// CleanupPreamble emits the shared POSIX sh cleanup function and subshell-safe
// EXIT trap setup that removes temporary package-client config directories
// created when a Dockerfile RUN step sources the BuildKit secret bundle.
func CleanupPreamble(configDirVar string) string {
	return strings.Join([]string{
		"packagemaze_docker_cleanup() {",
		`  PACKAGEMAZE_DOCKER_CLEANUP_IFS="$IFS"`,
		"  IFS=:",
		"  for packagemaze_docker_config_dir in ${PACKAGEMAZE_DOCKER_CONFIG_DIRS:-}; do",
		`    [ -n "$packagemaze_docker_config_dir" ] && rm -rf "$packagemaze_docker_config_dir"`,
		"  done",
		`  IFS="$PACKAGEMAZE_DOCKER_CLEANUP_IFS"`,
		"}",
		configDirVar + `="$(mktemp -d)"`,
		`PACKAGEMAZE_DOCKER_SCOPE="$$:${BASHPID:-}:${BASH_SUBSHELL:-0}:${ZSH_SUBSHELL:-0}"`,
		"PACKAGEMAZE_DOCKER_TRAP_OK=0",
		`if [ "${PACKAGEMAZE_DOCKER_CLEANUP_SCOPE:-}" = "$PACKAGEMAZE_DOCKER_SCOPE" ]; then`,
		`  trap > "$` + configDirVar + `/.packagemaze_traps"`,
		"  while IFS= read -r packagemaze_trap_line; do",
		`    case "$packagemaze_trap_line" in`,
		"      *packagemaze_docker_cleanup*EXIT* | *packagemaze_docker_cleanup*0*) PACKAGEMAZE_DOCKER_TRAP_OK=1 ;;",
		"    esac",
		`  done < "$` + configDirVar + `/.packagemaze_traps"`,
		`  rm -f "$` + configDirVar + `/.packagemaze_traps"`,
		"fi",
		`if [ "$PACKAGEMAZE_DOCKER_TRAP_OK" != "1" ]; then`,
		`  PACKAGEMAZE_DOCKER_CONFIG_DIRS=""`,
		`  PACKAGEMAZE_DOCKER_CLEANUP_SCOPE="$PACKAGEMAZE_DOCKER_SCOPE"`,
		"  trap packagemaze_docker_cleanup EXIT",
		"fi",
		"unset PACKAGEMAZE_DOCKER_SCOPE PACKAGEMAZE_DOCKER_TRAP_OK packagemaze_trap_line",
		`PACKAGEMAZE_DOCKER_CONFIG_DIRS="${PACKAGEMAZE_DOCKER_CONFIG_DIRS:-}:$`,
	}, "\n") + configDirVar + "\"\n"
}

// AuthPath strips the scheme and trailing slashes from a Feed Base URL so a
// protocol renderer can construct host+path-scoped credential entries.
func AuthPath(baseURL *url.URL) string {
	trimmed := strings.TrimRight(baseURL.EscapedPath(), "/")
	return baseURL.Host + trimmed
}

// Create renders and writes a mode-0600 BuildKit secret bundle file into dir.
func Create(dir string, req Request, registry Registry, fs Filesystem) (Bundle, error) {
	if err := ValidateToken(req.Token); err != nil {
		return Bundle{}, err
	}
	if req.Feed.BaseURL == nil {
		return Bundle{}, errors.New("Feed Base URL is required for a Docker secret bundle")
	}
	protocol := strings.ToLower(strings.TrimSpace(req.Feed.Protocol))
	renderer, ok := registry[protocol]
	if !ok {
		return Bundle{}, fmt.Errorf("unsupported Artifact Protocol %q for Docker secret bundle", req.Feed.Protocol)
	}
	secretID, err := ValidateSecretID(protocol, req.SecretID)
	if err != nil {
		return Bundle{}, err
	}
	req.Feed.Protocol = protocol
	req.SecretID = secretID
	script, err := renderer(req)
	if err != nil {
		return Bundle{}, err
	}
	if fs == nil {
		fs = OSFilesystem()
	}
	secretPath, err := fs.WriteSecretFile(dir, "packagemaze-"+protocol, []byte(script))
	if err != nil {
		return Bundle{}, err
	}
	return Bundle{
		SecretID:         secretID,
		SecretPath:       secretPath,
		SecretArgs:       fmt.Sprintf("--secret id=%s,src=%s", secretID, ShellQuote(secretPath)),
		SecretFiles:      fmt.Sprintf("%s=%s", secretID, secretPath),
		Feed:             req.Feed.Reference,
		FeedBaseURL:      strings.TrimRight(req.Feed.BaseURL.String(), "/"),
		ArtifactProtocol: protocol,
	}, nil
}

type osFilesystem struct{}

// OSFilesystem writes mode-0600 secret bundle files using exclusive creation.
func OSFilesystem() Filesystem {
	return osFilesystem{}
}

func (osFilesystem) WriteSecretFile(dir string, prefix string, content []byte) (string, error) {
	targetDir := strings.TrimSpace(dir)
	if targetDir == "" {
		targetDir = os.TempDir()
	}
	info, err := os.Lstat(targetDir)
	if err != nil {
		return "", fmt.Errorf("inspect output directory: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("output directory %s must not be a symlink", targetDir)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("output directory %s is not a directory", targetDir)
	}
	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return "", fmt.Errorf("generate secret bundle filename: %w", err)
	}
	path := filepath.Join(targetDir, fmt.Sprintf("%s.%s", prefix, hex.EncodeToString(suffix[:])))
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", fmt.Errorf("create secret bundle file: %w", err)
	}
	if _, err := file.Write(content); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return "", fmt.Errorf("write secret bundle file: %w", err)
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return "", fmt.Errorf("close secret bundle file: %w", err)
	}
	return path, nil
}
