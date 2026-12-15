package keystore

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// errSecretServiceAbsent distinguishes "no Secret Service is running in this
// session" (where falling back to the in-memory Linux kernel keyring is
// appropriate) from "Secret Service is present, but locked, dismissed, or
// timed out" (where we must fail closed and surface the real error).
var errSecretServiceAbsent = errors.New("Linux Secret Service is not running in this session")

func absentSecretServiceError(detail string) error {
	trimmed := strings.TrimSpace(detail)
	if trimmed == "" {
		return fmt.Errorf("%w: %w", ErrUnavailable, errSecretServiceAbsent)
	}
	return fmt.Errorf("%w: %w (%s)", ErrUnavailable, errSecretServiceAbsent, trimmed)
}

type secretServiceClient interface {
	Close() error
	ResolveCollection(ctx context.Context) (string, error)
	OpenSession(ctx context.Context) (string, error)
	CloseSession(ctx context.Context, sessionPath string) error
	Unlock(ctx context.Context, objectPath string) error
	CreateItem(ctx context.Context, collectionPath, label string, attributes map[string]string, sessionPath, secret string) error
	SearchItems(ctx context.Context, collectionPath string, attributes map[string]string) ([]string, error)
	GetSecret(ctx context.Context, itemPath, sessionPath string) (string, error)
	DeleteItem(ctx context.Context, itemPath string) error
}

type secretServiceDialer func(ctx context.Context, address string) (secretServiceClient, error)

type linuxSecretServiceStore struct {
	env      func(string) (string, bool)
	isSocket func(string) bool
	uid      int
	dial     secretServiceDialer
	timeout  time.Duration
	latch    timeoutLatch
}

func newLinuxSecretServiceStore(
	env func(string) (string, bool),
	isSocket func(string) bool,
	uid int,
	dial secretServiceDialer,
) *linuxSecretServiceStore {
	return newLinuxSecretServiceStoreWithTimeout(env, isSocket, uid, dial, defaultKeyringTimeout)
}

func newLinuxSecretServiceStoreWithTimeout(
	env func(string) (string, bool),
	isSocket func(string) bool,
	uid int,
	dial secretServiceDialer,
	timeout time.Duration,
) *linuxSecretServiceStore {
	if timeout <= 0 {
		timeout = defaultKeyringTimeout
	}
	return &linuxSecretServiceStore{
		env:      env,
		isSocket: isSocket,
		uid:      uid,
		dial:     dial,
		timeout:  timeout,
	}
}

func (s *linuxSecretServiceStore) Name() string { return "Linux Secret Service" }

func (s *linuxSecretServiceStore) effectiveTimeout() time.Duration {
	if s.timeout <= 0 {
		return defaultKeyringTimeout
	}
	return s.timeout
}

// resolveLinuxSessionBusAddress discovers the session D-Bus address without
// spawning dbus-launch: DBUS_SESSION_BUS_ADDRESS first, then the standard
// systemd user socket ($XDG_RUNTIME_DIR/bus or /run/user/<uid>/bus).
func resolveLinuxSessionBusAddress(
	env func(string) (string, bool),
	isSocket func(string) bool,
	uid int,
) (string, bool) {
	if env != nil {
		if addr, ok := env("DBUS_SESSION_BUS_ADDRESS"); ok && strings.TrimSpace(addr) != "" {
			return strings.TrimSpace(addr), true
		}
		if isSocket != nil {
			if runtimeDir, ok := env("XDG_RUNTIME_DIR"); ok && strings.TrimSpace(runtimeDir) != "" {
				sock := filepath.Join(strings.TrimSpace(runtimeDir), "bus")
				if isSocket(sock) {
					return "unix:path=" + escapeDBusAddressValue(sock), true
				}
			}
		}
	}
	if isSocket != nil && uid >= 0 {
		sock := fmt.Sprintf("/run/user/%d/bus", uid)
		if isSocket(sock) {
			return "unix:path=" + sock, true
		}
	}
	return "", false
}

func escapeDBusAddressValue(value string) string {
	var b strings.Builder
	b.Grow(len(value))
	for i := 0; i < len(value); i++ {
		c := value[i]
		isSafe := (c >= '0' && c <= '9') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			c == '-' || c == '_' || c == '/' || c == '.' || c == '\\' || c == '*'
		if isSafe {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02x", c)
		}
	}
	return b.String()
}

func isUnixSocket(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.Mode()&os.ModeSocket != 0
}

func (s *linuxSecretServiceStore) open(ctx context.Context) (secretServiceClient, error) {
	if err := s.latch.check(); err != nil {
		return nil, err
	}
	if s.dial == nil {
		return nil, absentSecretServiceError("D-Bus client is not configured")
	}
	address, ok := resolveLinuxSessionBusAddress(s.env, s.isSocket, s.uid)
	if !ok {
		return nil, absentSecretServiceError("no D-Bus session bus socket found")
	}
	client, err := s.dial(ctx, address)
	if err != nil {
		return nil, s.wrapError(ctx, "connect to Linux Secret Service", err)
	}
	return client, nil
}

func (s *linuxSecretServiceStore) wrapError(ctx context.Context, action string, err error, secrets ...string) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrTimeout) {
		return s.latch.record(err)
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return s.latch.record(timeoutError(s.effectiveTimeout()))
	}
	if errors.Is(err, ErrNotFound) {
		return ErrNotFound
	}
	if errors.Is(err, ErrUnavailable) {
		cleaned := scrubSecrets(err.Error(), secrets...)
		if cleaned == err.Error() {
			return err
		}
		if errors.Is(err, errSecretServiceAbsent) {
			return absentSecretServiceError(cleaned)
		}
		return fmt.Errorf("%w: %s", ErrUnavailable, cleaned)
	}
	cleaned := scrubSecrets(err.Error(), secrets...)
	if cleaned != "" {
		return fmt.Errorf("%s: %s", action, cleaned)
	}
	return errors.New(action)
}

// Set stores a secret directly via the Freedesktop Secret Service D-Bus API
// using the `service` and `username` lookup attributes expected by Python's
// keyring SecretStorage backend.
func (s *linuxSecretServiceStore) Set(service, account, secret string) error {
	if err := validateKey(service, account); err != nil {
		return err
	}
	if err := validateSecret(secret); err != nil {
		return err
	}
	if err := s.latch.check(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.effectiveTimeout())
	defer cancel()

	client, err := s.open(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = client.Close() }()

	collection, err := client.ResolveCollection(ctx)
	if err != nil {
		return s.wrapError(ctx, "resolve Linux Secret Service collection", err, secret)
	}
	if err := client.Unlock(ctx, collection); err != nil {
		return s.wrapError(ctx, "unlock Linux Secret Service collection", err, secret)
	}
	session, err := client.OpenSession(ctx)
	if err != nil {
		return s.wrapError(ctx, "open Linux Secret Service session", err, secret)
	}
	defer closeSecretSession(client, session)

	label := fmt.Sprintf("PackageMaze (%s)", service)
	attrs := map[string]string{
		"service":  service,
		"username": account,
	}
	if err := client.CreateItem(ctx, collection, label, attrs, session, secret); err != nil {
		return s.wrapError(ctx, "store secret in Linux Secret Service", err, secret)
	}
	return nil
}

func (s *linuxSecretServiceStore) Get(service, account string) (string, error) {
	if err := validateKey(service, account); err != nil {
		return "", err
	}
	if err := s.latch.check(); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.effectiveTimeout())
	defer cancel()

	client, err := s.open(ctx)
	if err != nil {
		return "", err
	}
	defer func() { _ = client.Close() }()

	collection, err := client.ResolveCollection(ctx)
	if err != nil {
		return "", s.wrapError(ctx, "resolve Linux Secret Service collection", err)
	}
	if err := client.Unlock(ctx, collection); err != nil {
		return "", s.wrapError(ctx, "unlock Linux Secret Service collection", err)
	}
	items, err := client.SearchItems(ctx, collection, map[string]string{
		"service":  service,
		"username": account,
	})
	if err != nil {
		return "", s.wrapError(ctx, "search Linux Secret Service", err)
	}
	if len(items) == 0 {
		return "", ErrNotFound
	}
	if err := client.Unlock(ctx, items[0]); err != nil {
		return "", s.wrapError(ctx, "unlock Linux Secret Service item", err)
	}
	session, err := client.OpenSession(ctx)
	if err != nil {
		return "", s.wrapError(ctx, "open Linux Secret Service session", err)
	}
	defer closeSecretSession(client, session)

	secret, err := client.GetSecret(ctx, items[0], session)
	if err != nil {
		return "", s.wrapError(ctx, "read secret from Linux Secret Service", err)
	}
	value := strings.TrimRight(secret, "\r\n")
	if value == "" {
		return "", ErrNotFound
	}
	return value, nil
}

func (s *linuxSecretServiceStore) Delete(service, account string) error {
	if err := validateKey(service, account); err != nil {
		return err
	}
	if err := s.latch.check(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.effectiveTimeout())
	defer cancel()

	client, err := s.open(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = client.Close() }()

	collection, err := client.ResolveCollection(ctx)
	if err != nil {
		return s.wrapError(ctx, "resolve Linux Secret Service collection", err)
	}
	if err := client.Unlock(ctx, collection); err != nil {
		return s.wrapError(ctx, "unlock Linux Secret Service collection", err)
	}
	items, err := client.SearchItems(ctx, collection, map[string]string{
		"service":  service,
		"username": account,
	})
	if err != nil {
		return s.wrapError(ctx, "search Linux Secret Service", err)
	}
	if len(items) == 0 {
		return ErrNotFound
	}
	for _, item := range items {
		if err := client.DeleteItem(ctx, item); err != nil && !errors.Is(err, ErrNotFound) {
			return s.wrapError(ctx, "delete secret from Linux Secret Service", err)
		}
	}
	return nil
}

func closeSecretSession(client secretServiceClient, session string) {
	if session == "" {
		return
	}
	closeCtx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	_ = client.CloseSession(closeCtx, session)
}

// linuxCompositeStore uses Freedesktop Secret Service (D-Bus) when present, and
// falls back to the in-memory Linux kernel keyring (keyctl) ONLY when Secret
// Service is absent from the session (headless SSH or WSL2). Present-but-failed
// Secret Service errors (locked, dismissed prompt, timeout) fail closed.
type linuxCompositeStore struct {
	env      func(string) (string, bool)
	primary  Store
	fallback Store

	mu       sync.RWMutex
	lastUsed Store
}

func newLinuxCompositeStore(env func(string) (string, bool), primary Store, fallback Store) *linuxCompositeStore {
	return &linuxCompositeStore{
		env:      env,
		primary:  primary,
		fallback: fallback,
	}
}

func (s *linuxCompositeStore) recordActive(store Store) {
	s.mu.Lock()
	s.lastUsed = store
	s.mu.Unlock()
}

func (s *linuxCompositeStore) activeStore() Store {
	s.mu.RLock()
	active := s.lastUsed
	s.mu.RUnlock()
	if active != nil {
		return active
	}
	return s.primary
}

func (s *linuxCompositeStore) Name() string {
	if active := s.activeStore(); active != nil {
		return active.Name()
	}
	return "Linux Secret Service"
}

func (s *linuxCompositeStore) SupportsNativePyPI() bool {
	return SupportsNativePyPI(s.activeStore())
}

func (s *linuxCompositeStore) Set(service, account, secret string) error {
	err := s.primary.Set(service, account, secret)
	if err == nil {
		s.recordActive(s.primary)
		return nil
	}
	if !errors.Is(err, errSecretServiceAbsent) {
		return err
	}
	if s.fallback == nil {
		return s.unavailableError(err, nil)
	}
	if fbErr := s.fallback.Set(service, account, secret); fbErr != nil {
		if errors.Is(fbErr, ErrUnavailable) {
			return s.unavailableError(err, fbErr)
		}
		return fbErr
	}
	s.recordActive(s.fallback)
	return nil
}

func (s *linuxCompositeStore) Get(service, account string) (string, error) {
	secret, err := s.primary.Get(service, account)
	if err == nil {
		s.recordActive(s.primary)
		return secret, nil
	}
	if errors.Is(err, ErrNotFound) {
		if s.fallback != nil {
			if fbSecret, fbErr := s.fallback.Get(service, account); fbErr == nil {
				s.recordActive(s.fallback)
				return fbSecret, nil
			}
		}
		s.recordActive(s.primary)
		return "", ErrNotFound
	}
	if !errors.Is(err, errSecretServiceAbsent) {
		return "", err
	}
	if s.fallback == nil {
		return "", s.unavailableError(err, nil)
	}
	fbSecret, fbErr := s.fallback.Get(service, account)
	if fbErr == nil {
		s.recordActive(s.fallback)
		return fbSecret, nil
	}
	if errors.Is(fbErr, ErrNotFound) {
		s.recordActive(s.fallback)
		return "", ErrNotFound
	}
	if errors.Is(fbErr, ErrUnavailable) {
		return "", s.unavailableError(err, fbErr)
	}
	return "", fbErr
}

func (s *linuxCompositeStore) Delete(service, account string) error {
	err := s.primary.Delete(service, account)
	primaryAbsent := errors.Is(err, errSecretServiceAbsent)
	primaryDeleted := err == nil
	if err != nil && !errors.Is(err, ErrNotFound) && !primaryAbsent {
		return err
	}
	if s.fallback == nil {
		if primaryAbsent {
			return s.unavailableError(err, nil)
		}
		return err
	}
	fbErr := s.fallback.Delete(service, account)
	if fbErr == nil {
		if primaryAbsent {
			s.recordActive(s.fallback)
		}
		return nil
	}
	if primaryDeleted {
		return nil
	}
	if primaryAbsent {
		if errors.Is(fbErr, ErrNotFound) {
			return ErrNotFound
		}
		if errors.Is(fbErr, ErrUnavailable) {
			return s.unavailableError(err, fbErr)
		}
		return fbErr
	}
	return ErrNotFound
}

func (s *linuxCompositeStore) unavailableError(primaryErr error, fallbackErr error) error {
	if isWSLEnvironment(s.env) {
		return fmt.Errorf(
			"%w: no Linux Secret Service or kernel keyring is available in WSL2; set MAZE_TOKEN, start a desktop Secret Service, or use the Windows maze.exe binary with Windows Credential Manager",
			ErrUnavailable,
		)
	}
	if fallbackErr != nil {
		return fmt.Errorf("%w: no Linux Secret Service (D-Bus) or kernel keyring is available (%v; %v)", ErrUnavailable, primaryErr, fallbackErr)
	}
	return primaryErr
}

func isWSLEnvironment(env func(string) (string, bool)) bool {
	if env == nil {
		return false
	}
	for _, key := range []string{"WSL_DISTRO_NAME", "WSL_INTEROP"} {
		if value, ok := env(key); ok && strings.TrimSpace(value) != "" {
			return true
		}
	}
	return false
}
