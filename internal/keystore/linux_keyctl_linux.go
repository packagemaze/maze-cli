//go:build linux

package keystore

import (
	"errors"
	"fmt"
	"net/url"

	"golang.org/x/sys/unix"
)

const (
	// Possessor: all (0x3f), User (UID): all (0x3f), Group: none, Other: none.
	keyctlPermPossessorAndUserAll uint32 = 0x3f3f0000

	keyctlDescriptionPrefix = "packagemaze:"
	keyctlMaxReadAttempts   = 4
)

type keyctlSyscalls struct {
	getKeyringID func(id int, create bool) (int, error)
	addKey       func(keyType, desc string, payload []byte, ringID int) (int, error)
	setPerm      func(id int, perm uint32) error
	link         func(keyID, ringID int) error
	unlink       func(keyID, ringID int) error
	revoke       func(keyID int) error
	search       func(ringID int, keyType, desc string) (int, error)
	read         func(keyID int, buf []byte) (int, error)
}

func unixKeyctlSyscalls() keyctlSyscalls {
	return keyctlSyscalls{
		getKeyringID: unix.KeyctlGetKeyringID,
		addKey:       unix.AddKey,
		setPerm:      unix.KeyctlSetperm,
		link: func(keyID, ringID int) error {
			_, err := unix.KeyctlInt(unix.KEYCTL_LINK, keyID, ringID, 0, 0)
			return err
		},
		unlink: func(keyID, ringID int) error {
			_, err := unix.KeyctlInt(unix.KEYCTL_UNLINK, keyID, ringID, 0, 0)
			return err
		},
		revoke: func(keyID int) error {
			_, err := unix.KeyctlInt(unix.KEYCTL_REVOKE, keyID, 0, 0, 0)
			return err
		},
		search: func(ringID int, keyType, desc string) (int, error) {
			return unix.KeyctlSearch(ringID, keyType, desc, 0)
		},
		read: func(keyID int, buf []byte) (int, error) {
			return unix.KeyctlBuffer(unix.KEYCTL_READ, keyID, buf, 0)
		},
	}
}

// linuxKeyctlStore stores secrets in non-swappable Linux kernel keyring memory
// via the keyctl(2) and add_key(2) syscalls. Keys live only in kernel RAM for
// the current UID and are cleared on logout or reboot; nothing is written to
// disk. Seccomp-restricted containers that block keyctl fail closed with
// ErrUnavailable.
type linuxKeyctlStore struct {
	targetRing  int
	stagingRing int
	sys         keyctlSyscalls
}

func newLinuxKeyctlStore() *linuxKeyctlStore {
	return &linuxKeyctlStore{
		targetRing:  unix.KEY_SPEC_USER_KEYRING,
		stagingRing: unix.KEY_SPEC_PROCESS_KEYRING,
		sys:         unixKeyctlSyscalls(),
	}
}

func (s *linuxKeyctlStore) Name() string             { return "Linux kernel keyring (in-memory)" }
func (s *linuxKeyctlStore) SupportsNativePyPI() bool { return false }

func keyctlDescription(service, account string) string {
	return keyctlDescriptionPrefix + url.QueryEscape(service) + ":" + url.QueryEscape(account)
}

// Set stages the key in the caller-private process keyring so we retain
// possession while setting strict UID-only permissions (0x3f3f0000), links it
// atomically into the target user keyring, and unlinks the staging reference.
func (s *linuxKeyctlStore) Set(service, account, secret string) error {
	if err := validateKey(service, account); err != nil {
		return err
	}
	if err := validateSecret(secret); err != nil {
		return err
	}
	targetRingID, err := s.sys.getKeyringID(s.targetRing, true)
	if err != nil {
		return classifyKeyctlError("open Linux kernel keyring", err)
	}
	desc := keyctlDescription(service, account)
	payload := []byte(secret)
	defer clear(payload)

	keyID, err := s.sys.addKey("user", desc, payload, s.stagingRing)
	if err != nil {
		return classifyKeyctlError("stage secret in Linux kernel keyring", err)
	}
	if err := s.sys.setPerm(keyID, keyctlPermPossessorAndUserAll); err != nil {
		_ = s.sys.unlink(keyID, s.stagingRing)
		return classifyKeyctlError("set permissions on Linux kernel keyring secret", err)
	}
	if s.targetRing != s.stagingRing {
		if err := s.sys.link(keyID, targetRingID); err != nil {
			_ = s.sys.unlink(keyID, s.stagingRing)
			return classifyKeyctlError("link secret into Linux kernel keyring", err)
		}
		_ = s.sys.unlink(keyID, s.stagingRing)
	}
	return nil
}

// Get is strictly read-only: it never creates a missing keyring.
func (s *linuxKeyctlStore) Get(service, account string) (string, error) {
	if err := validateKey(service, account); err != nil {
		return "", err
	}
	targetRingID, err := s.sys.getKeyringID(s.targetRing, false)
	if err != nil {
		if errors.Is(err, unix.ENOKEY) {
			return "", ErrNotFound
		}
		return "", classifyKeyctlError("open Linux kernel keyring", err)
	}
	keyID, err := s.sys.search(targetRingID, "user", keyctlDescription(service, account))
	if err != nil {
		if isKeyctlMissing(err) {
			return "", ErrNotFound
		}
		return "", classifyKeyctlError("search Linux kernel keyring", err)
	}
	buf, err := s.readPayload(keyID)
	if err != nil {
		if isKeyctlMissing(err) {
			return "", ErrNotFound
		}
		return "", classifyKeyctlError("read secret from Linux kernel keyring", err)
	}
	defer clear(buf)
	if len(buf) == 0 {
		return "", ErrNotFound
	}
	return string(buf), nil
}

func (s *linuxKeyctlStore) Delete(service, account string) error {
	if err := validateKey(service, account); err != nil {
		return err
	}
	targetRingID, err := s.sys.getKeyringID(s.targetRing, false)
	if err != nil {
		if errors.Is(err, unix.ENOKEY) {
			return ErrNotFound
		}
		return classifyKeyctlError("open Linux kernel keyring", err)
	}
	keyID, err := s.sys.search(targetRingID, "user", keyctlDescription(service, account))
	if err != nil {
		if isKeyctlMissing(err) {
			return ErrNotFound
		}
		return classifyKeyctlError("search Linux kernel keyring", err)
	}
	if err := s.sys.unlink(keyID, targetRingID); err != nil {
		if isKeyctlMissing(err) {
			return ErrNotFound
		}
		return classifyKeyctlError("unlink secret from Linux kernel keyring", err)
	}
	// Best-effort revoke invalidates the payload immediately in kernel memory.
	_ = s.sys.revoke(keyID)
	return nil
}

func (s *linuxKeyctlStore) readPayload(keyID int) ([]byte, error) {
	var buf []byte
	for attempts := 0; attempts < keyctlMaxReadAttempts; attempts++ {
		n, err := s.sys.read(keyID, buf)
		if err != nil {
			clear(buf)
			return nil, err
		}
		if n <= len(buf) {
			return buf[:n], nil
		}
		clear(buf)
		buf = make([]byte, n)
	}
	clear(buf)
	return nil, errors.New("Linux kernel keyring payload size changed during read")
}

func isKeyctlMissing(err error) bool {
	return errors.Is(err, unix.ENOKEY) || errors.Is(err, unix.EKEYREVOKED) || errors.Is(err, unix.EKEYEXPIRED)
}

func classifyKeyctlError(action string, err error) error {
	if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) || errors.Is(err, unix.ENOSYS) {
		return fmt.Errorf("%w: %s: %v", ErrUnavailable, action, err)
	}
	return fmt.Errorf("%s: %w", action, err)
}
