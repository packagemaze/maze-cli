package keystore

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestMemoryStoreRoundTrip(t *testing.T) {
	store := NewMemoryStore()
	if !SupportsNativePyPI(store) {
		t.Fatal("MemoryStore should report native PyPI keyring support")
	}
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

func TestMacOSStorePinsSystemBinaryUsesInteractiveStdinHexAndNeverExposesSecretInArgv(t *testing.T) {
	const token = "pm_live_macos_secret_42"
	var lookedUp string
	var gotName string
	var gotArgs []string
	var gotStdin string

	store := newMacOSStore(commandRunner{
		lookPath: func(file string) (string, error) {
			lookedUp = file
			return file, nil
		},
		run: func(ctx context.Context, name string, args []string, stdin string) (string, string, int, error) {
			if _, ok := ctx.Deadline(); !ok {
				t.Fatal("expected deadline on macOS security invocation")
			}
			gotName, gotArgs, gotStdin = name, args, stdin
			return "", "", 0, nil
		},
	})
	if err := store.Set(ProfileService, "acme", token); err != nil {
		t.Fatal(err)
	}
	if lookedUp != "/usr/bin/security" {
		t.Fatalf("lookPath = %q, want pinned /usr/bin/security", lookedUp)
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

func TestMacOSStoreScrubsSecretsRejectsBadKeysAndMapsStatuses(t *testing.T) {
	const token = "pm_macos_scrub_secret"
	hexToken := hex.EncodeToString([]byte(token))

	store := newMacOSStore(commandRunner{
		lookPath: func(file string) (string, error) { return file, nil },
		run: func(_ context.Context, _ string, _ []string, _ string) (string, string, int, error) {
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
	if err := store.Set("-s", "acme", token); err == nil {
		t.Fatal("expected leading-dash service rejection")
	}
	if err := store.Set(ProfileService, "-a", token); err == nil {
		t.Fatal("expected leading-dash account rejection")
	}
	if err := store.Set(ProfileService, "acme", strings.Repeat("a", 2500)); err == nil {
		t.Fatal("expected oversized secret to be rejected before truncation")
	}

	notFoundStore := newMacOSStore(commandRunner{
		lookPath: func(file string) (string, error) { return file, nil },
		run: func(_ context.Context, _ string, _ []string, _ string) (string, string, int, error) {
			return "", "security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain.", 44, errors.New("exit 44")
		},
	})
	if _, err := notFoundStore.Get(ProfileService, "acme"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get exit 44 = %v, want ErrNotFound", err)
	}

	lockedStore := newMacOSStore(commandRunner{
		lookPath: func(file string) (string, error) { return file, nil },
		run: func(_ context.Context, _ string, _ []string, _ string) (string, string, int, error) {
			return "", "User interaction is not allowed.", 36, errors.New("exit 36")
		},
	})
	if _, err := lockedStore.Get(ProfileService, "acme"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Get exit 36 = %v, want ErrUnavailable", err)
	}
}

func TestMacOSStoreTimeoutShortCircuitsSubsequentCalls(t *testing.T) {
	var runs atomic.Int32
	store := newMacOSStoreWithTimeout(commandRunner{
		lookPath: func(file string) (string, error) { return file, nil },
		run: func(ctx context.Context, _ string, _ []string, _ string) (string, string, int, error) {
			runs.Add(1)
			<-ctx.Done()
			return "", "", -1, ctx.Err()
		},
	}, 20*time.Millisecond)

	if _, err := store.Get(ProfileService, "acme"); !errors.Is(err, ErrTimeout) || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("first Get = %v, want ErrTimeout and ErrUnavailable", err)
	}
	if err := store.Set(ProfileService, "acme", "pm_secret"); !errors.Is(err, ErrTimeout) || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("second Set = %v, want latched ErrTimeout", err)
	}
	if err := store.Delete(ProfileService, "acme"); !errors.Is(err, ErrTimeout) || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("third Delete = %v, want latched ErrTimeout", err)
	}
	if got := runs.Load(); got != 1 {
		t.Fatalf("security subprocess ran %d times, want 1 (subsequent calls must short-circuit)", got)
	}
}

type fakeSecretServiceClient struct {
	collection       string
	items            map[string]fakeSecretItem
	nextID           int
	unlocked         []string
	sessionClosed    bool
	resolveErr       error
	unlockErr        error
	createErr        error
	blockOnCreate    bool
	blockOnResolve   bool
	createAttributes map[string]string
}

type fakeSecretItem struct {
	attrs  map[string]string
	secret string
}

func newFakeSecretServiceClient() *fakeSecretServiceClient {
	return &fakeSecretServiceClient{
		collection: "/org/freedesktop/secrets/collection/default",
		items:      map[string]fakeSecretItem{},
	}
}

func (f *fakeSecretServiceClient) Close() error { return nil }

func (f *fakeSecretServiceClient) ResolveCollection(ctx context.Context) (string, error) {
	if f.blockOnResolve {
		<-ctx.Done()
		return "", ctx.Err()
	}
	if f.resolveErr != nil {
		return "", f.resolveErr
	}
	return f.collection, nil
}

func (f *fakeSecretServiceClient) OpenSession(context.Context) (string, error) {
	return "/org/freedesktop/secrets/session/s1", nil
}

func (f *fakeSecretServiceClient) CloseSession(context.Context, string) error {
	f.sessionClosed = true
	return nil
}

func (f *fakeSecretServiceClient) Unlock(_ context.Context, objectPath string) error {
	if f.unlockErr != nil {
		return f.unlockErr
	}
	f.unlocked = append(f.unlocked, objectPath)
	return nil
}

func (f *fakeSecretServiceClient) CreateItem(ctx context.Context, _ string, _ string, attributes map[string]string, _ string, secret string) error {
	if f.blockOnCreate {
		<-ctx.Done()
		return ctx.Err()
	}
	if f.createErr != nil {
		return f.createErr
	}
	f.createAttributes = attributes
	for path, existing := range f.items {
		if existing.attrs["service"] == attributes["service"] && existing.attrs["username"] == attributes["username"] {
			f.items[path] = fakeSecretItem{attrs: attributes, secret: secret}
			return nil
		}
	}
	f.nextID++
	path := fmt.Sprintf("/org/freedesktop/secrets/collection/default/%d", f.nextID)
	f.items[path] = fakeSecretItem{attrs: attributes, secret: secret}
	return nil
}

func (f *fakeSecretServiceClient) SearchItems(_ context.Context, _ string, attributes map[string]string) ([]string, error) {
	var out []string
	for path, item := range f.items {
		if item.attrs["service"] == attributes["service"] && item.attrs["username"] == attributes["username"] {
			out = append(out, path)
		}
	}
	return out, nil
}

func (f *fakeSecretServiceClient) GetSecret(_ context.Context, itemPath, _ string) (string, error) {
	item, ok := f.items[itemPath]
	if !ok {
		return "", ErrNotFound
	}
	return item.secret, nil
}

func (f *fakeSecretServiceClient) DeleteItem(_ context.Context, itemPath string) error {
	if _, ok := f.items[itemPath]; !ok {
		return ErrNotFound
	}
	delete(f.items, itemPath)
	return nil
}

func TestResolveLinuxSessionBusAddressPrefersEnvThenSystemdSockets(t *testing.T) {
	env := func(values map[string]string) func(string) (string, bool) {
		return func(key string) (string, bool) {
			v, ok := values[key]
			return v, ok
		}
	}
	sockets := func(paths ...string) func(string) bool {
		set := map[string]bool{}
		for _, p := range paths {
			set[p] = true
		}
		return func(p string) bool { return set[p] }
	}

	if got, ok := resolveLinuxSessionBusAddress(
		env(map[string]string{"DBUS_SESSION_BUS_ADDRESS": "unix:path=/tmp/custom-bus"}),
		sockets("/run/user/1000/bus"),
		1000,
	); !ok || got != "unix:path=/tmp/custom-bus" {
		t.Fatalf("explicit env = (%q, %v)", got, ok)
	}

	if got, ok := resolveLinuxSessionBusAddress(
		env(map[string]string{"XDG_RUNTIME_DIR": "/run/user/1001"}),
		sockets("/run/user/1001/bus"),
		1001,
	); !ok || got != "unix:path=/run/user/1001/bus" {
		t.Fatalf("XDG_RUNTIME_DIR socket = (%q, %v)", got, ok)
	}

	if got, ok := resolveLinuxSessionBusAddress(
		env(map[string]string{}),
		sockets("/run/user/1002/bus"),
		1002,
	); !ok || got != "unix:path=/run/user/1002/bus" {
		t.Fatalf("UID socket = (%q, %v)", got, ok)
	}

	if got, ok := resolveLinuxSessionBusAddress(env(map[string]string{}), sockets(), 1002); ok || got != "" {
		t.Fatalf("headless = (%q, %v), want empty/false", got, ok)
	}
}

func TestLinuxSecretServiceStoreRoundTripAndTimeoutShortCircuit(t *testing.T) {
	const token = "pm_live_linux_dbus_99"
	client := newFakeSecretServiceClient()
	var dialedAddr string

	store := newLinuxSecretServiceStore(
		func(string) (string, bool) { return "", false },
		func(p string) bool { return p == "/run/user/1000/bus" },
		1000,
		func(_ context.Context, addr string) (secretServiceClient, error) {
			dialedAddr = addr
			return client, nil
		},
	)

	pypiSvc := "https://pkg.packagemaze.com/acme/pypi/simple/"
	if err := store.Set(pypiSvc, PyPIKeyringAccount, token); err != nil {
		t.Fatal(err)
	}
	if dialedAddr != "unix:path=/run/user/1000/bus" {
		t.Fatalf("dialedAddr = %q", dialedAddr)
	}
	if client.createAttributes["service"] != pypiSvc || client.createAttributes["username"] != PyPIKeyringAccount {
		t.Fatalf("attributes = %+v", client.createAttributes)
	}
	if !client.sessionClosed {
		t.Fatal("expected Secret Service session to be closed")
	}

	got, err := store.Get(pypiSvc, PyPIKeyringAccount)
	if err != nil || got != token {
		t.Fatalf("Get = %q, %v", got, err)
	}
	if err := store.Delete(pypiSvc, PyPIKeyringAccount); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Get(pypiSvc, PyPIKeyringAccount); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get after delete = %v, want ErrNotFound", err)
	}

	// Scrub secret from errors.
	client.createErr = errors.New("dbus boom containing " + token)
	err = store.Set(ProfileService, "acme", token)
	if err == nil || strings.Contains(err.Error(), token) {
		t.Fatalf("expected scrubbed error, got %v", err)
	}

	// Timeout latches and short-circuits subsequent dials.
	var dials atomic.Int32
	slowClient := newFakeSecretServiceClient()
	slowClient.blockOnResolve = true
	slowStore := newLinuxSecretServiceStoreWithTimeout(
		func(k string) (string, bool) { return "unix:path=/run/user/1000/bus", k == "DBUS_SESSION_BUS_ADDRESS" },
		nil,
		1000,
		func(context.Context, string) (secretServiceClient, error) {
			dials.Add(1)
			return slowClient, nil
		},
		20*time.Millisecond,
	)
	if _, err := slowStore.Get(ProfileService, "acme"); !errors.Is(err, ErrTimeout) || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("slow Get = %v, want ErrTimeout and ErrUnavailable", err)
	}
	if err := slowStore.Set(ProfileService, "acme", token); !errors.Is(err, ErrTimeout) {
		t.Fatalf("second Set = %v, want latched ErrTimeout", err)
	}
	if got := dials.Load(); got != 1 {
		t.Fatalf("dialed %d times, want 1 after timeout latch", got)
	}
}

type nonPyPIMemoryStore struct {
	*MemoryStore
}

func (nonPyPIMemoryStore) Name() string             { return "Linux kernel keyring (in-memory)" }
func (nonPyPIMemoryStore) SupportsNativePyPI() bool { return false }

func TestLinuxCompositeStoreFallbackAndWSLHint(t *testing.T) {
	noEnv := func(string) (string, bool) { return "", false }

	// 1. Secret Service absent -> falls back to keyctl, reports keyctl Name and non-native PyPI.
	absentPrimary := newLinuxSecretServiceStore(noEnv, func(string) bool { return false }, 1000, nil)
	fallback := nonPyPIMemoryStore{MemoryStore: NewMemoryStore()}
	composite := newLinuxCompositeStore(noEnv, absentPrimary, fallback)

	if err := composite.Set(ProfileService, "acme", "pm_keyctl_secret"); err != nil {
		t.Fatal(err)
	}
	if composite.Name() != "Linux kernel keyring (in-memory)" {
		t.Fatalf("Name = %q", composite.Name())
	}
	if SupportsNativePyPI(composite) {
		t.Fatal("expected SupportsNativePyPI=false when active backend is keyctl")
	}
	if got, err := composite.Get(ProfileService, "acme"); err != nil || got != "pm_keyctl_secret" {
		t.Fatalf("Get = %q, %v", got, err)
	}
	if err := composite.Delete(ProfileService, "acme"); err != nil {
		t.Fatal(err)
	}
	if _, err := composite.Get(ProfileService, "acme"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get after delete = %v, want ErrNotFound", err)
	}

	// 2. Secret Service present but locked/timed out -> MUST NOT fall back to keyctl.
	lockedClient := newFakeSecretServiceClient()
	lockedClient.unlockErr = fmt.Errorf("%w: Secret Service unlock prompt was dismissed", ErrUnavailable)
	lockedPrimary := newLinuxSecretServiceStore(
		func(k string) (string, bool) { return "unix:path=/run/user/1000/bus", k == "DBUS_SESSION_BUS_ADDRESS" },
		nil,
		1000,
		func(context.Context, string) (secretServiceClient, error) { return lockedClient, nil },
	)
	lockedComposite := newLinuxCompositeStore(noEnv, lockedPrimary, nonPyPIMemoryStore{MemoryStore: NewMemoryStore()})
	if err := lockedComposite.Set(ProfileService, "acme", "pm_secret"); !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "dismissed") {
		t.Fatalf("locked Set = %v, want dismissed ErrUnavailable (must not fall back)", err)
	}

	// 3. Both absent in WSL2 -> returns ErrUnavailable with WSL2-specific hint.
	wslEnv := func(k string) (string, bool) {
		if k == "WSL_DISTRO_NAME" {
			return "Ubuntu-24.04", true
		}
		return "", false
	}
	wslComposite := newLinuxCompositeStore(
		wslEnv,
		newLinuxSecretServiceStore(wslEnv, func(string) bool { return false }, 1000, nil),
		UnavailableStore{Reason: "keyctl blocked by seccomp"},
	)
	err := wslComposite.Set(ProfileService, "acme", "pm_secret")
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("WSL Set = %v, want ErrUnavailable", err)
	}
	if !strings.Contains(err.Error(), "WSL2") || !strings.Contains(err.Error(), "maze.exe") {
		t.Fatalf("WSL error missing tailored hint: %q", err.Error())
	}
}

func TestWindowsCredentialBlobUTF16AndUTF8RoundTrip(t *testing.T) {
	cases := []string{
		"pm_win_secret_!@#_123",
		"pm_even_1234",
		"pm_unicode_🔐_token",
	}
	for _, token := range cases {
		encoded := encodeWindowsCredentialBlob(token)
		if got := decodeWindowsCredentialBlob(encoded); got != token {
			t.Fatalf("UTF-16LE round-trip(%q) = %q", token, got)
		}
	}

	// UTF-16LE with BOM.
	withBOM := append([]byte{0xFF, 0xFE}, encodeWindowsCredentialBlob("pm_bom_token")...)
	if got := decodeWindowsCredentialBlob(withBOM); got != "pm_bom_token" {
		t.Fatalf("BOM decode = %q", got)
	}

	// Externally written even-length UTF-8 secret must NOT be misinterpreted as UTF-16LE.
	if got := decodeWindowsCredentialBlob([]byte("pm_live_1234")); got != "pm_live_1234" {
		t.Fatalf("even-length UTF-8 decode = %q, want pm_live_1234", got)
	}
	// Odd-length UTF-8 secret.
	if got := decodeWindowsCredentialBlob([]byte("pm_live_123")); got != "pm_live_123" {
		t.Fatalf("odd-length UTF-8 decode = %q, want pm_live_123", got)
	}

	if got := windowsCompoundTarget("https://pkg.packagemaze.com/acme/pypi/simple/", "__token__"); got != "__token__@https://pkg.packagemaze.com/acme/pypi/simple/" {
		t.Fatalf("compound = %q", got)
	}
}
