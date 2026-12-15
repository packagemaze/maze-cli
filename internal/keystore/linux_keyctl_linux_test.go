//go:build linux

package keystore

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"runtime"
	"testing"

	dbus "github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"
)

func randomTestAccount(t *testing.T) string {
	t.Helper()
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		t.Fatal(err)
	}
	return "maze-test-" + hex.EncodeToString(buf[:])
}

func TestLinuxKeyctlStoreDeterministicSyscallFlow(t *testing.T) {
	const userRingID = 700
	type keyRecord struct {
		desc    string
		payload []byte
		perm    uint32
		revoked bool
	}
	nextID := 1000
	keys := map[int]*keyRecord{}
	rings := map[int]map[string]int{
		unix.KEY_SPEC_PROCESS_KEYRING: {},
	}
	userRingCreated := false

	store := &linuxKeyctlStore{
		targetRing:  unix.KEY_SPEC_USER_KEYRING,
		stagingRing: unix.KEY_SPEC_PROCESS_KEYRING,
		sys: keyctlSyscalls{
			getKeyringID: func(id int, create bool) (int, error) {
				if id != unix.KEY_SPEC_USER_KEYRING {
					t.Fatalf("unexpected keyring spec %d", id)
				}
				if !userRingCreated {
					if !create {
						return 0, unix.ENOKEY
					}
					userRingCreated = true
					rings[userRingID] = map[string]int{}
				}
				return userRingID, nil
			},
			addKey: func(keyType, desc string, payload []byte, ringID int) (int, error) {
				if keyType != "user" || ringID != unix.KEY_SPEC_PROCESS_KEYRING {
					t.Fatalf("addKey(%q, %q, ring=%d)", keyType, desc, ringID)
				}
				nextID++
				copied := append([]byte(nil), payload...)
				keys[nextID] = &keyRecord{desc: desc, payload: copied}
				rings[ringID][desc] = nextID
				return nextID, nil
			},
			setPerm: func(id int, perm uint32) error {
				if perm != keyctlPermPossessorAndUserAll {
					t.Fatalf("perm = 0x%x, want 0x%x", perm, keyctlPermPossessorAndUserAll)
				}
				keys[id].perm = perm
				return nil
			},
			link: func(keyID, ringID int) error {
				rec := keys[keyID]
				rings[ringID][rec.desc] = keyID
				return nil
			},
			unlink: func(keyID, ringID int) error {
				rec := keys[keyID]
				if cur, ok := rings[ringID][rec.desc]; ok && cur == keyID {
					delete(rings[ringID], rec.desc)
					return nil
				}
				return unix.ENOKEY
			},
			revoke: func(keyID int) error {
				keys[keyID].revoked = true
				return nil
			},
			search: func(ringID int, keyType, desc string) (int, error) {
				if keyType != "user" {
					t.Fatalf("unexpected search type %q", keyType)
				}
				keyID, ok := rings[ringID][desc]
				if !ok {
					return 0, unix.ENOKEY
				}
				if keys[keyID].revoked {
					return 0, unix.EKEYREVOKED
				}
				return keyID, nil
			},
			read: func(keyID int, buf []byte) (int, error) {
				rec := keys[keyID]
				if rec.revoked {
					return 0, unix.EKEYREVOKED
				}
				copy(buf, rec.payload)
				return len(rec.payload), nil
			},
		},
	}

	// Read-only Get before Set must not create the user keyring.
	if _, err := store.Get(ProfileService, "acme"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("initial Get = %v, want ErrNotFound", err)
	}
	if userRingCreated {
		t.Fatal("Get created missing user keyring; Get must be strictly read-only")
	}

	if err := store.Set(ProfileService, "acme", "pm_keyctl_v1"); err != nil {
		t.Fatalf("Set v1: %v", err)
	}
	if len(rings[unix.KEY_SPEC_PROCESS_KEYRING]) != 0 {
		t.Fatalf("staging process keyring retained %d leaked key(s)", len(rings[unix.KEY_SPEC_PROCESS_KEYRING]))
	}
	if got, err := store.Get(ProfileService, "acme"); err != nil || got != "pm_keyctl_v1" {
		t.Fatalf("Get v1 = %q, %v", got, err)
	}

	// Overwriting replaces the linked key cleanly.
	if err := store.Set(ProfileService, "acme", "pm_keyctl_v2_longer"); err != nil {
		t.Fatalf("Set v2: %v", err)
	}
	if got, err := store.Get(ProfileService, "acme"); err != nil || got != "pm_keyctl_v2_longer" {
		t.Fatalf("Get v2 = %q, %v", got, err)
	}

	// Delete unlinks AND revokes the key.
	desc := keyctlDescription(ProfileService, "acme")
	activeID := rings[userRingID][desc]
	if err := store.Delete(ProfileService, "acme"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if !keys[activeID].revoked {
		t.Fatal("expected Delete to revoke the unlinked key")
	}
	if _, err := store.Get(ProfileService, "acme"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get after delete = %v, want ErrNotFound", err)
	}
	if err := store.Delete(ProfileService, "acme"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Delete missing = %v, want ErrNotFound", err)
	}
}

func TestLinuxKeyctlStoreThreadKeyringRoundTrip(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	store := &linuxKeyctlStore{
		targetRing:  unix.KEY_SPEC_THREAD_KEYRING,
		stagingRing: unix.KEY_SPEC_THREAD_KEYRING,
		sys:         unixKeyctlSyscalls(),
	}
	if store.Name() != "Linux kernel keyring (in-memory)" {
		t.Fatalf("Name = %q", store.Name())
	}
	if SupportsNativePyPI(store) {
		t.Fatal("keyctl store must report SupportsNativePyPI=false")
	}

	account := randomTestAccount(t)
	if _, err := store.Get(ProfileService, account); errors.Is(err, ErrUnavailable) {
		t.Skipf("Linux keyctl syscall unavailable in this sandbox: %v", err)
	} else if !errors.Is(err, ErrNotFound) {
		t.Fatalf("initial Get = %v, want ErrNotFound", err)
	}

	if err := store.Set(ProfileService, account, "pm_keyctl_v1"); err != nil {
		t.Fatalf("Set v1: %v", err)
	}
	if got, err := store.Get(ProfileService, account); err != nil || got != "pm_keyctl_v1" {
		t.Fatalf("Get v1 = %q, %v", got, err)
	}
	if err := store.Set(ProfileService, account, "pm_keyctl_v2_longer_token"); err != nil {
		t.Fatalf("Set v2: %v", err)
	}
	if got, err := store.Get(ProfileService, account); err != nil || got != "pm_keyctl_v2_longer_token" {
		t.Fatalf("Get v2 = %q, %v", got, err)
	}
	if err := store.Delete(ProfileService, account); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := store.Get(ProfileService, account); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get after delete = %v, want ErrNotFound", err)
	}
	if err := store.Delete(ProfileService, account); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Delete missing = %v, want ErrNotFound", err)
	}
}

func TestLinuxKeyctlStoreUserKeyringStagingRoundTrip(t *testing.T) {
	store := newLinuxKeyctlStore()
	account := randomTestAccount(t)
	t.Cleanup(func() { _ = store.Delete(ProfileService, account) })

	if _, err := store.Get(ProfileService, account); errors.Is(err, ErrUnavailable) {
		t.Skipf("Linux keyctl syscall unavailable in this sandbox: %v", err)
	} else if !errors.Is(err, ErrNotFound) {
		t.Fatalf("initial Get = %v, want ErrNotFound", err)
	}

	if err := store.Set(ProfileService, account, "pm_user_ring_v1"); err != nil {
		t.Fatalf("Set v1: %v", err)
	}
	if got, err := store.Get(ProfileService, account); err != nil || got != "pm_user_ring_v1" {
		t.Fatalf("Get v1 = %q, %v", got, err)
	}
	if err := store.Set(ProfileService, account, "pm_user_ring_v2"); err != nil {
		t.Fatalf("Set v2: %v", err)
	}
	if got, err := store.Get(ProfileService, account); err != nil || got != "pm_user_ring_v2" {
		t.Fatalf("Get v2 = %q, %v", got, err)
	}
	if err := store.Delete(ProfileService, account); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := store.Get(ProfileService, account); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get after delete = %v, want ErrNotFound", err)
	}
}

func TestClassifyKeyctlAndDBusErrors(t *testing.T) {
	for _, errno := range []unix.Errno{unix.EPERM, unix.EACCES, unix.ENOSYS} {
		err := classifyKeyctlError("open Linux kernel keyring", errno)
		if !errors.Is(err, ErrUnavailable) {
			t.Fatalf("errno %v = %v, want ErrUnavailable", errno, err)
		}
	}
	if err := classifyKeyctlError("open Linux kernel keyring", unix.EDQUOT); errors.Is(err, ErrUnavailable) {
		t.Fatalf("EDQUOT should not map to ErrUnavailable: %v", err)
	}

	ctx := context.Background()
	for _, name := range []string{
		"org.freedesktop.DBus.Error.ServiceUnknown",
		"org.freedesktop.DBus.Error.NameHasNoOwner",
		"org.freedesktop.DBus.Error.Spawn.ExecFailed",
	} {
		err := classifyDBusError(ctx, "open session", dbus.Error{Name: name})
		if !errors.Is(err, errSecretServiceAbsent) || !errors.Is(err, ErrUnavailable) {
			t.Fatalf("dbus %s = %v, want errSecretServiceAbsent + ErrUnavailable", name, err)
		}
	}
	if err := classifyDBusError(ctx, "unlock", dbus.Error{Name: "org.freedesktop.Secret.Error.IsLocked"}); !errors.Is(err, ErrUnavailable) || errors.Is(err, errSecretServiceAbsent) {
		t.Fatalf("IsLocked = %v, want ErrUnavailable without errSecretServiceAbsent", err)
	}
	if err := classifyDBusError(ctx, "get", dbus.Error{Name: "org.freedesktop.Secret.Error.NoSuchObject"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("NoSuchObject = %v, want ErrNotFound", err)
	}
	if err := classifyDBusError(ctx, "get", dbus.Error{Name: "org.freedesktop.DBus.Error.NoReply"}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("NoReply = %v, want DeadlineExceeded", err)
	}
}
