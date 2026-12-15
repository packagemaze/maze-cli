package keystore

import (
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func TestMemoryStoreRoundTrip(t *testing.T) {
	store := NewMemoryStore()
	if _, err := store.Get(ProfileService, "acme"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get missing = %v, want ErrNotFound", err)
	}
	if err := store.Set(ProfileService, "acme", "pm_secret_123"); err != nil {
		t.Fatal(err)
	}
	got, err := store.Get(ProfileService, "acme")
	if err != nil || got != "pm_secret_123" {
		t.Fatalf("Get = %q, %v", got, err)
	}
	if err := store.Set(ProfileService, "acme", "pm_secret_updated"); err != nil {
		t.Fatal(err)
	}
	got, err = store.Get(ProfileService, "acme")
	if err != nil || got != "pm_secret_updated" {
		t.Fatalf("Get updated = %q, %v", got, err)
	}
	if err := store.Delete(ProfileService, "acme"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Get(ProfileService, "acme"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get after delete = %v, want ErrNotFound", err)
	}
	if err := store.Delete(ProfileService, "acme"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Delete missing = %v, want ErrNotFound", err)
	}
}

func TestMemoryStoreRejectsBadInputs(t *testing.T) {
	store := NewMemoryStore()
	if err := store.Set("", "acme", "pm_secret"); err == nil {
		t.Fatal("expected empty service error")
	}
	if err := store.Set(ProfileService, "", "pm_secret"); err == nil {
		t.Fatal("expected empty account error")
	}
	if err := store.Set(ProfileService, "acme\nline", "pm_secret"); err == nil {
		t.Fatal("expected control character rejection")
	}
	if err := store.Set(ProfileService, "acme", ""); err == nil {
		t.Fatal("expected empty secret rejection")
	}
	if err := store.Set(ProfileService, "acme", "pm_a\npm_b"); err == nil {
		t.Fatal("expected multiline secret rejection")
	}
}

func TestUnavailableStoreFailsClosed(t *testing.T) {
	store := UnavailableStore{Reason: "headless session"}
	if err := store.Set(ProfileService, "acme", "pm_secret"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Set = %v, want ErrUnavailable", err)
	}
	if _, err := store.Get(ProfileService, "acme"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Get = %v, want ErrUnavailable", err)
	}
	if err := store.Delete(ProfileService, "acme"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Delete = %v, want ErrUnavailable", err)
	}
}

func TestPyPIKeyringService(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"https://pkg.packagemaze.com/acme/pypi", "https://pkg.packagemaze.com/acme/pypi/simple/"},
		{"https://pkg.packagemaze.com/acme/pypi/", "https://pkg.packagemaze.com/acme/pypi/simple/"},
		{"https://pkg.packagemaze.com/acme/pypi/simple", "https://pkg.packagemaze.com/acme/pypi/simple/"},
		{"https://pkg.packagemaze.com/acme/pypi/simple/", "https://pkg.packagemaze.com/acme/pypi/simple/"},
		{"   ", ""},
	}
	for _, tc := range cases {
		if got := PyPIKeyringService(tc.in); got != tc.want {
			t.Fatalf("PyPIKeyringService(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestMacOSStoreUsesInteractiveStdinHexAndNeverExposesSecretInArgv(t *testing.T) {
	const token = "pm_live_macos_secret_42"
	var gotName string
	var gotArgs []string
	var gotStdin string

	store := newMacOSStore(commandRunner{
		lookPath: func(file string) (string, error) { return "/usr/bin/" + file, nil },
		run: func(name string, args []string, stdin string) (string, string, int, error) {
			gotName, gotArgs, gotStdin = name, args, stdin
			return "", "", 0, nil
		},
	})
	if err := store.Set(ProfileService, "acme", token); err != nil {
		t.Fatal(err)
	}
	if gotName != "/usr/bin/security" || len(gotArgs) != 1 || gotArgs[0] != "-i" {
		t.Fatalf("security invocation = %q %v, want /usr/bin/security [-i]", gotName, gotArgs)
	}
	if strings.Contains(strings.Join(gotArgs, " "), token) {
		t.Fatal("secret appeared in argv")
	}
	wantHex := hex.EncodeToString([]byte(token))
	wantLine := `add-generic-password -U -a "acme" -s "packagemaze.com" -X ` + wantHex + "\n"
	if gotStdin != wantLine {
		t.Fatalf("stdin = %q, want %q", gotStdin, wantLine)
	}
}

func TestMacOSStoreScrubsSecretsFromErrorsAndMapsStatuses(t *testing.T) {
	const token = "pm_macos_scrub_secret"
	hexToken := hex.EncodeToString([]byte(token))

	store := newMacOSStore(commandRunner{
		lookPath: func(file string) (string, error) { return "/usr/bin/" + file, nil },
		run: func(name string, args []string, stdin string) (string, string, int, error) {
			return "", "failed echoing " + token + " and " + hexToken, 50, errors.New("exit 50")
		},
	})
	err := store.Set(ProfileService, "acme", token)
	if err == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(err.Error(), token) || strings.Contains(err.Error(), hexToken) {
		t.Fatalf("secret leaked in macOS Keychain error: %q", err.Error())
	}

	notFoundStore := newMacOSStore(commandRunner{
		lookPath: func(file string) (string, error) { return "/usr/bin/" + file, nil },
		run: func(name string, args []string, stdin string) (string, string, int, error) {
			return "", "security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain.", 44, errors.New("exit 44")
		},
	})
	if _, err := notFoundStore.Get(ProfileService, "acme"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get exit 44 = %v, want ErrNotFound", err)
	}

	lockedStore := newMacOSStore(commandRunner{
		lookPath: func(file string) (string, error) { return "/usr/bin/" + file, nil },
		run: func(name string, args []string, stdin string) (string, string, int, error) {
			return "", "User interaction is not allowed.", 36, errors.New("exit 36")
		},
	})
	if _, err := lockedStore.Get(ProfileService, "acme"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Get exit 36 = %v, want ErrUnavailable", err)
	}

	if err := store.Set(ProfileService, "acme", strings.Repeat("a", 2500)); err == nil {
		t.Fatal("expected oversized secret to be rejected before truncation")
	}
}

func TestLinuxSecretServiceStoreUsesStdinAndFailsClosedHeadless(t *testing.T) {
	const token = "pm_live_linux_secret_99"
	// Headless (no DBUS_SESSION_BUS_ADDRESS) must fail closed without invoking secret-tool.
	headless := newLinuxSecretServiceStore(
		func(string) (string, bool) { return "", false },
		commandRunner{
			lookPath: func(string) (string, error) { t.Fatal("should not look up secret-tool without D-Bus"); return "", nil },
			run: func(string, []string, string) (string, string, int, error) {
				t.Fatal("should not run")
				return "", "", 0, nil
			},
		},
	)
	if err := headless.Set(ProfileService, "acme", token); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("headless Set = %v, want ErrUnavailable", err)
	}

	// Desktop session stores via stdin with Python-keyring-compatible service + username attributes.
	var gotArgs []string
	var gotStdin string
	desktop := newLinuxSecretServiceStore(
		func(k string) (string, bool) {
			if k == "DBUS_SESSION_BUS_ADDRESS" {
				return "unix:path=/run/user/1000/bus", true
			}
			return "", false
		},
		commandRunner{
			lookPath: func(file string) (string, error) { return "/usr/bin/" + file, nil },
			run: func(name string, args []string, stdin string) (string, string, int, error) {
				gotArgs, gotStdin = args, stdin
				if len(args) > 0 && args[0] == "lookup" {
					return token + "\n", "", 0, nil
				}
				return "", "", 0, nil
			},
		},
	)
	if err := desktop.Set("https://pkg.packagemaze.com/acme/pypi/simple/", PyPIKeyringAccount, token); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(gotArgs, " "), token) {
		t.Fatal("secret appeared in secret-tool argv")
	}
	if gotStdin != token {
		t.Fatalf("secret-tool stdin = %q, want %q", gotStdin, token)
	}
	joined := strings.Join(gotArgs, " ")
	if !strings.Contains(joined, "service https://pkg.packagemaze.com/acme/pypi/simple/ username __token__") {
		t.Fatalf("secret-tool args = %v", gotArgs)
	}
	got, err := desktop.Get("https://pkg.packagemaze.com/acme/pypi/simple/", PyPIKeyringAccount)
	if err != nil || got != token {
		t.Fatalf("Get = %q, %v", got, err)
	}

	// Exit 1 with empty stderr maps to ErrNotFound.
	missing := newLinuxSecretServiceStore(
		func(k string) (string, bool) { return "unix:path=/run/user/1000/bus", k == "DBUS_SESSION_BUS_ADDRESS" },
		commandRunner{
			lookPath: func(file string) (string, error) { return "/usr/bin/" + file, nil },
			run:      func(string, []string, string) (string, string, int, error) { return "", "", 1, errors.New("exit 1") },
		},
	)
	if _, err := missing.Get(ProfileService, "acme"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing Get = %v, want ErrNotFound", err)
	}
}

func TestWindowsCredentialBlobUTF16RoundTrip(t *testing.T) {
	const token = "pm_win_secret_!@#_123"
	encoded := encodeWindowsCredentialBlob(token)
	if len(encoded) != len(token)*2 {
		t.Fatalf("UTF-16LE length = %d, want %d", len(encoded), len(token)*2)
	}
	if got := decodeWindowsCredentialBlob(encoded); got != token {
		t.Fatalf("decoded = %q, want %q", got, token)
	}
	if got := windowsCompoundTarget("https://pkg.packagemaze.com/acme/pypi/simple/", "__token__"); got != "__token__@https://pkg.packagemaze.com/acme/pypi/simple/" {
		t.Fatalf("compound = %q", got)
	}
}
