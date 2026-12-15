package keystore

import (
	"fmt"
	"strings"
)

const linuxSecretToolBinary = "secret-tool"

type linuxSecretServiceStore struct {
	env    func(string) (string, bool)
	runner commandRunner
}

func newLinuxSecretServiceStore(env func(string) (string, bool), runner commandRunner) *linuxSecretServiceStore {
	return &linuxSecretServiceStore{env: env, runner: runner}
}

func (s *linuxSecretServiceStore) Name() string { return "Linux Secret Service" }

func (s *linuxSecretServiceStore) checkAvailable() (string, error) {
	if s.env == nil {
		return "", fmt.Errorf("%w: no environment configured", ErrUnavailable)
	}
	bus, ok := s.env("DBUS_SESSION_BUS_ADDRESS")
	if !ok || strings.TrimSpace(bus) == "" {
		return "", fmt.Errorf("%w: DBUS_SESSION_BUS_ADDRESS is not set (headless or non-desktop session)", ErrUnavailable)
	}
	bin, err := s.runner.lookPath(linuxSecretToolBinary)
	if err != nil {
		return "", fmt.Errorf("%w: secret-tool (libsecret) is not installed", ErrUnavailable)
	}
	return bin, nil
}

// Set stores a secret via `secret-tool store` reading the secret from stdin and
// setting the `service` and `username` attributes used by Python's keyring
// SecretService backend.
func (s *linuxSecretServiceStore) Set(service, account, secret string) error {
	if err := validateKey(service, account); err != nil {
		return err
	}
	if err := validateSecret(secret); err != nil {
		return err
	}
	bin, err := s.checkAvailable()
	if err != nil {
		return err
	}
	label := fmt.Sprintf("PackageMaze (%s)", service)
	_, stderr, exitCode, runErr := s.runner.run(bin, []string{
		"store",
		"--label=" + label,
		"service", service,
		"username", account,
	}, secret)
	if runErr != nil {
		return classifyLinuxError("store secret in Linux Secret Service", exitCode, scrubSecrets(stderr, secret))
	}
	return nil
}

func (s *linuxSecretServiceStore) Get(service, account string) (string, error) {
	if err := validateKey(service, account); err != nil {
		return "", err
	}
	bin, err := s.checkAvailable()
	if err != nil {
		return "", err
	}
	stdout, stderr, exitCode, runErr := s.runner.run(bin, []string{
		"lookup",
		"service", service,
		"username", account,
	}, "")
	if runErr != nil {
		cleanErr := scrubSecrets(stderr)
		if exitCode == 1 && cleanErr == "" {
			return "", ErrNotFound
		}
		return "", classifyLinuxError("read secret from Linux Secret Service", exitCode, cleanErr)
	}
	value := strings.TrimRight(stdout, "\r\n")
	if value == "" {
		return "", ErrNotFound
	}
	return value, nil
}

func (s *linuxSecretServiceStore) Delete(service, account string) error {
	if err := validateKey(service, account); err != nil {
		return err
	}
	bin, err := s.checkAvailable()
	if err != nil {
		return err
	}
	_, stderr, exitCode, runErr := s.runner.run(bin, []string{
		"clear",
		"service", service,
		"username", account,
	}, "")
	if runErr != nil {
		return classifyLinuxError("delete secret from Linux Secret Service", exitCode, scrubSecrets(stderr))
	}
	return nil
}

func classifyLinuxError(action string, exitCode int, stderr string) error {
	lower := strings.ToLower(stderr)
	if strings.Contains(lower, "cannot autolaunch") ||
		strings.Contains(lower, "dbus") ||
		strings.Contains(lower, "d-bus") ||
		strings.Contains(lower, "no such interface") ||
		strings.Contains(lower, "serviceunknown") ||
		strings.Contains(lower, "cannot create an item in a locked collection") ||
		strings.Contains(lower, "locked") {
		if stderr != "" {
			return fmt.Errorf("%w: %s", ErrUnavailable, stderr)
		}
		return fmt.Errorf("%w: Linux Secret Service is unavailable or locked", ErrUnavailable)
	}
	if stderr != "" {
		return fmt.Errorf("%s: %s", action, stderr)
	}
	return fmt.Errorf("%s (exit status %d)", action, exitCode)
}
