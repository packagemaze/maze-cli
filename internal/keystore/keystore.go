// Package keystore stores PackageMaze Token Secrets in the operating system's
// native credential store (macOS Keychain, Windows Credential Manager, or Linux
// Secret Service). Secrets are never written to plaintext files on disk; when no
// OS keyring is available, operations fail closed with ErrUnavailable.
package keystore

import (
	"bytes"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"sync"
)

const (
	// ProfileService is the OS keyring service name for saved maze profiles.
	ProfileService = "packagemaze.com"

	// PyPIKeyringAccount is the username pip, uv, and Poetry look up when using
	// Python's keyring library against a PackageMaze PyPI Feed.
	PyPIKeyringAccount = "__token__"
)

var (
	// ErrNotFound means the OS keyring is reachable, but no item exists for the
	// requested service and account.
	ErrNotFound = errors.New("secret not found in OS keyring")

	// ErrUnavailable means no unlocked OS keyring is available in this session
	// (for example, a headless SSH session or container without D-Bus).
	ErrUnavailable = errors.New("OS keyring is unavailable")
)

// Store reads, writes, and deletes secrets in an OS-native credential store.
type Store interface {
	Name() string
	Set(service, account, secret string) error
	Get(service, account string) (string, error)
	Delete(service, account string) error
}

// PyPIKeyringService returns the canonical Simple index URL that pip and uv
// pass as the keyring service name for a PackageMaze PyPI Feed.
func PyPIKeyringService(feedBaseURL string) string {
	trimmed := strings.TrimSpace(feedBaseURL)
	if trimmed == "" {
		return ""
	}
	trimmed = strings.TrimRight(trimmed, "/")
	if strings.HasSuffix(trimmed, "/simple") {
		return trimmed + "/"
	}
	return trimmed + "/simple/"
}

func validateKey(service, account string) error {
	if strings.TrimSpace(service) == "" {
		return errors.New("keyring service must not be empty")
	}
	if strings.TrimSpace(account) == "" {
		return errors.New("keyring account must not be empty")
	}
	if containsControl(service) || containsControl(account) {
		return errors.New("keyring key contains control characters")
	}
	return nil
}

func validateSecret(secret string) error {
	if secret == "" {
		return errors.New("keyring secret must not be empty")
	}
	if strings.ContainsAny(secret, "\r\n\x00") {
		return errors.New("keyring secret contains unsupported line breaks or NUL bytes")
	}
	return nil
}

func containsControl(value string) bool {
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// commandRunner lets platform CLI-backed stores be unit tested without calling
// real OS binaries or touching developer machine credentials.
type commandRunner struct {
	lookPath func(file string) (string, error)
	run      func(name string, args []string, stdin string) (stdout string, stderr string, exitCode int, err error)
}

func osCommandRunner() commandRunner {
	return commandRunner{
		lookPath: exec.LookPath,
		run: func(name string, args []string, stdin string) (string, string, int, error) {
			cmd := exec.Command(name, args...)
			if stdin != "" {
				cmd.Stdin = strings.NewReader(stdin)
			}
			var outBuf, errBuf bytes.Buffer
			cmd.Stdout = &outBuf
			cmd.Stderr = &errBuf
			err := cmd.Run()
			exitCode := 0
			if err != nil {
				var exitErr *exec.ExitError
				if errors.As(err, &exitErr) {
					exitCode = exitErr.ExitCode()
				} else {
					exitCode = -1
				}
			}
			return outBuf.String(), errBuf.String(), exitCode, err
		},
	}
}

// scrubSecrets removes any secret values from diagnostic text returned by OS
// keyring commands.
func scrubSecrets(text string, secrets ...string) string {
	cleaned := strings.TrimSpace(text)
	for _, s := range secrets {
		if s != "" {
			cleaned = strings.ReplaceAll(cleaned, s, "[redacted]")
		}
	}
	return cleaned
}

// MemoryStore is an in-memory Store for dependency-injected tests.
type MemoryStore struct {
	mu    sync.RWMutex
	items map[memoryKey]string
}

type memoryKey struct {
	service string
	account string
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{items: map[memoryKey]string{}}
}

func (m *MemoryStore) Name() string { return "memory" }

func (m *MemoryStore) Set(service, account, secret string) error {
	if err := validateKey(service, account); err != nil {
		return err
	}
	if err := validateSecret(secret); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.items == nil {
		m.items = map[memoryKey]string{}
	}
	m.items[memoryKey{service: service, account: account}] = secret
	return nil
}

func (m *MemoryStore) Get(service, account string) (string, error) {
	if err := validateKey(service, account); err != nil {
		return "", err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	value, ok := m.items[memoryKey{service: service, account: account}]
	if !ok {
		return "", ErrNotFound
	}
	return value, nil
}

func (m *MemoryStore) Delete(service, account string) error {
	if err := validateKey(service, account); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	key := memoryKey{service: service, account: account}
	if _, ok := m.items[key]; !ok {
		return ErrNotFound
	}
	delete(m.items, key)
	return nil
}

// UnavailableStore always fails closed with ErrUnavailable.
type UnavailableStore struct {
	Reason string
}

func (u UnavailableStore) Name() string { return "unavailable" }

func (u UnavailableStore) unavailableErr() error {
	if strings.TrimSpace(u.Reason) == "" {
		return ErrUnavailable
	}
	return fmt.Errorf("%w: %s", ErrUnavailable, strings.TrimSpace(u.Reason))
}

func (u UnavailableStore) Set(_, _, _ string) error        { return u.unavailableErr() }
func (u UnavailableStore) Get(_, _ string) (string, error) { return "", u.unavailableErr() }
func (u UnavailableStore) Delete(_, _ string) error        { return u.unavailableErr() }
