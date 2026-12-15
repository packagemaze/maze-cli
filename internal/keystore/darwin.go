package keystore

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// macOS security -i enforces a 4096-byte interactive command line buffer; keep
// a margin so a write is never silently truncated.
const maxSecurityInteractiveLineLen = 4000

const (
	macOSSecurityBinary     = "security"
	macOSExitItemNotFound   = 44
	macOSExitAuthFailed     = 36
	macOSExitInteractionNot = 51
)

type macOSStore struct {
	runner commandRunner
}

func newMacOSStore(runner commandRunner) *macOSStore {
	return &macOSStore{runner: runner}
}

func (s *macOSStore) Name() string { return "macOS Keychain" }

func (s *macOSStore) securityPath() (string, error) {
	path, err := s.runner.lookPath(macOSSecurityBinary)
	if err != nil {
		return "", fmt.Errorf("%w: macOS security CLI not found", ErrUnavailable)
	}
	return path, nil
}

func validateMacOSKey(service, account string) error {
	if err := validateKey(service, account); err != nil {
		return err
	}
	if strings.ContainsAny(service, `"\\`) || strings.ContainsAny(account, `"\\`) {
		return errors.New("keyring key contains characters unsupported by macOS Keychain interactive mode")
	}
	return nil
}

// Set writes a generic password to the macOS Keychain via `security -i` over
// stdin using `-X <hex>`, keeping the secret out of process argv/ps listings.
func (s *macOSStore) Set(service, account, secret string) error {
	if err := validateMacOSKey(service, account); err != nil {
		return err
	}
	if err := validateSecret(secret); err != nil {
		return err
	}
	bin, err := s.securityPath()
	if err != nil {
		return err
	}
	hexSecret := hex.EncodeToString([]byte(secret))
	line := fmt.Sprintf(`add-generic-password -U -a "%s" -s "%s" -X %s`, account, service, hexSecret) + "\n"
	if len(line) > maxSecurityInteractiveLineLen {
		return errors.New("secret exceeds macOS Keychain interactive command line limit")
	}
	_, stderr, exitCode, runErr := s.runner.run(bin, []string{"-i"}, line)
	if runErr != nil {
		return classifyMacOSError("store secret in macOS Keychain", exitCode, scrubSecrets(stderr, secret, hexSecret))
	}
	return nil
}

func (s *macOSStore) Get(service, account string) (string, error) {
	if err := validateMacOSKey(service, account); err != nil {
		return "", err
	}
	bin, err := s.securityPath()
	if err != nil {
		return "", err
	}
	stdout, stderr, exitCode, runErr := s.runner.run(bin, []string{
		"find-generic-password",
		"-s", service,
		"-a", account,
		"-w",
	}, "")
	if runErr != nil {
		return "", classifyMacOSError("read secret from macOS Keychain", exitCode, scrubSecrets(stderr))
	}
	return strings.TrimRight(stdout, "\r\n"), nil
}

func (s *macOSStore) Delete(service, account string) error {
	if err := validateMacOSKey(service, account); err != nil {
		return err
	}
	bin, err := s.securityPath()
	if err != nil {
		return err
	}
	_, stderr, exitCode, runErr := s.runner.run(bin, []string{
		"delete-generic-password",
		"-s", service,
		"-a", account,
	}, "")
	if runErr != nil {
		return classifyMacOSError("delete secret from macOS Keychain", exitCode, scrubSecrets(stderr))
	}
	return nil
}

func classifyMacOSError(action string, exitCode int, stderr string) error {
	lower := strings.ToLower(stderr)
	if exitCode == macOSExitItemNotFound || strings.Contains(lower, "could not be found") {
		return ErrNotFound
	}
	if exitCode == macOSExitAuthFailed ||
		exitCode == macOSExitInteractionNot ||
		strings.Contains(lower, "user interaction is not allowed") ||
		strings.Contains(lower, "keychain is locked") ||
		strings.Contains(lower, "no keychain is available") {
		if stderr != "" {
			return fmt.Errorf("%w: %s", ErrUnavailable, stderr)
		}
		return fmt.Errorf("%w: macOS Keychain is locked or non-interactive", ErrUnavailable)
	}
	if stderr != "" {
		return fmt.Errorf("%s: %s", action, stderr)
	}
	return fmt.Errorf("%s (exit status %d)", action, exitCode)
}
