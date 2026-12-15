package login

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/packagemaze/maze-cli/internal/keystore"
)

const secret = "pm_test_secret_never_printed"

type fakeServer struct {
	collectAnswers []func(http.ResponseWriter)
	collects       atomic.Int32
	started        StartRequest
	verified       string
	verifyAnswer   func(http.ResponseWriter)
}

func (f *fakeServer) handler(t *testing.T) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/auth/token-flows", func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&f.started); err != nil {
			t.Fatal(err)
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"flow_id":"tfl_1","collect_secret":"collect_1","approval_url":"https://www.packagemaze.com/settings/tokens/approve/tfl_1","expires_at":"2026-11-20T10:10:00Z","interval_seconds":2}`))
	})
	mux.HandleFunc("POST /v1/auth/token-flows/tfl_1/collect", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["collect_secret"] != "collect_1" {
			t.Fatalf("collect without the collect secret: %v", body)
		}
		n := int(f.collects.Add(1)) - 1
		f.collectAnswers[min(n, len(f.collectAnswers)-1)](w)
	})
	mux.HandleFunc("POST /v1/tokens/verify", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		if f.verifyAnswer != nil {
			f.verifyAnswer(w)
			return
		}
		if body["token_secret"] != secret {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		f.verified = body["feed_id"]
		_, _ = w.Write([]byte(`{"verified":true}`))
	})
	return mux
}

func pending(w http.ResponseWriter) {
	w.WriteHeader(http.StatusAccepted)
	_, _ = w.Write([]byte(`{"status":"pending","expires_at":"2026-11-20T10:10:00Z"}`))
}

func collected(w http.ResponseWriter) {
	_, _ = w.Write([]byte(`{"status":"collected","token_secret":"` + secret + `","token_id":"tok_1","token_name":"maze CLI on laptop","user_login":"alice","access":"read","feed_selection":{"kind":"selected","feed_ids":["feed_npm"]},"feeds":[{"id":"feed_npm","name":"npm","artifact_protocol":"npm","feed_base_url":"https://pkg.packagemaze.com/acme/npm"}],"expires_at":"2027-05-19T10:00:00Z","organization":{"id":"org_1","name":"Acme","slug":"acme"}}`))
}

func refusal(status int, code string) func(http.ResponseWriter) {
	return refusalAfter(status, code, "")
}

func refusalAfter(status int, code string, retryAfter string) func(http.ResponseWriter) {
	return func(w http.ResponseWriter) {
		if retryAfter != "" {
			w.Header().Set("Retry-After", retryAfter)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"detail":{"code":"` + code + `","message":"The Token request ended.","recovery":"Run maze auth login again."}}`))
	}
}

func run(t *testing.T, fake *fakeServer, config Config) (Result, string, string, error) {
	t.Helper()
	result, configDir, _, stderr, err := runWithStore(t, context.Background(), fake, config, keystore.NewMemoryStore(), func(context.Context, time.Duration) error { return nil })
	return result, configDir, stderr, err
}

// runWith starts the clock ten minutes before the request expires; each sleep advances it.
func runWith(t *testing.T, ctx context.Context, fake *fakeServer, config Config, sleep func(context.Context, time.Duration) error) (Result, string, string, error) {
	t.Helper()
	result, configDir, _, stderr, err := runWithStore(t, ctx, fake, config, keystore.NewMemoryStore(), sleep)
	return result, configDir, stderr, err
}

func runWithStore(t *testing.T, ctx context.Context, fake *fakeServer, config Config, store keystore.Store, sleep func(context.Context, time.Duration) error) (Result, string, keystore.Store, string, error) {
	t.Helper()
	now := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	server := httptest.NewServer(fake.handler(t))
	t.Cleanup(server.Close)
	configDir := t.TempDir()
	var stderr bytes.Buffer
	var opened string
	config.APIURL = server.URL + "/v1"
	result, err := Run(ctx, config, Dependencies{
		ConfigDir:   func() (string, error) { return configDir, nil },
		HTTPClient:  server.Client(),
		Hostname:    func() (string, error) { return "laptop", nil },
		OpenBrowser: func(url string) error { opened = url; return nil },
		SecretStore: store,
		Sleep: func(ctx context.Context, d time.Duration) error {
			now = now.Add(d)
			return sleep(ctx, d)
		},
		Now:    func() time.Time { return now },
		Stderr: &stderr,
	})
	if strings.Contains(stderr.String(), secret) {
		t.Fatal("the Token Secret reached stderr")
	}
	if opened != "" && !strings.Contains(stderr.String(), opened) {
		t.Fatalf("the approval URL was opened but not printed: %q", stderr.String())
	}
	return result, configDir, store, stderr.String(), err
}

func TestLoginSavesTheApprovedTokenToTheOSKeyringAndVerifiesIt(t *testing.T) {
	fake := &fakeServer{collectAnswers: []func(http.ResponseWriter){pending, pending, collected}}
	store := keystore.NewMemoryStore()
	result, configDir, _, stderr, err := runWithStore(t, context.Background(), fake, Config{Organization: "acme", Feeds: []string{"acme/npm"}, PackageClientURL: "https://pkg.packagemaze.com"}, store, func(context.Context, time.Duration) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if fake.started.Access != "read" || fake.started.TokenName != "maze CLI on laptop" {
		t.Fatalf("unexpected start request: %+v", fake.started)
	}
	if feeds, ok := fake.started.Feeds.([]any); !ok || len(feeds) != 1 || feeds[0] != "npm" {
		t.Fatalf("feeds: %#v", fake.started.Feeds)
	}
	if strings.Contains(stderr, "code") {
		t.Fatalf("maze printed a code the approval page no longer asks for: %q", stderr)
	}
	if fake.collects.Load() != 3 || fake.verified != "feed_npm" {
		t.Fatalf("collects=%d verified=%q", fake.collects.Load(), fake.verified)
	}
	if result.Profile != "acme" || result.Organization.Name != "Acme" || result.UserLogin != "alice" || result.KeyringName != "memory" {
		t.Fatalf("result: %+v", result)
	}
	if strings.Contains(stderr, secret) {
		t.Fatal("the Token Secret reached stderr")
	}
	path := CredentialsPath(configDir)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
		t.Fatalf("credentials file mode %v is readable by others", info.Mode().Perm())
	}
	content, _ := os.ReadFile(path)
	if strings.Contains(string(content), secret) {
		t.Fatalf("Token Secret was written to credentials.json in plaintext: %s", content)
	}
	var file credentialsFile
	if err := json.Unmarshal(content, &file); err != nil {
		t.Fatalf("profile not saved: %s", content)
	}
	saved := file.Profiles["acme"]
	if saved.PackageClientURL != "https://pkg.packagemaze.com" || saved.Organization != "acme" || saved.SecretBackend != SecretBackendKeyring || saved.UserLogin != "alice" {
		t.Fatalf("profile = %+v", saved)
	}
	stored, err := store.Get(keystore.ProfileService, "acme")
	if err != nil || stored != secret {
		t.Fatalf("keyring secret = %q, %v", stored, err)
	}
}

func TestLoginSeedsPyPIKeyringEntriesForPyPIFeeds(t *testing.T) {
	fake := &fakeServer{collectAnswers: []func(http.ResponseWriter){
		func(w http.ResponseWriter) {
			_, _ = w.Write([]byte(`{"status":"collected","token_secret":"` + secret + `","token_id":"tok_2","token_name":"maze CLI on laptop","user_login":"alice","access":"read","feed_selection":{"kind":"all_current_and_future"},"feeds":[{"id":"feed_npm","name":"npm","artifact_protocol":"npm","feed_base_url":"https://pkg.packagemaze.com/acme/npm"},{"id":"feed_pypi","name":"pypi","artifact_protocol":"pypi","feed_base_url":"https://pkg.packagemaze.com/acme/pypi"}],"expires_at":"2027-05-19T10:00:00Z","organization":{"id":"org_1","name":"Acme","slug":"acme"}}`))
		},
	}}
	store := keystore.NewMemoryStore()
	result, configDir, _, _, err := runWithStore(t, context.Background(), fake, Config{Organization: "acme", PackageClientURL: "https://pkg.packagemaze.com"}, store, func(context.Context, time.Duration) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if !result.NativePyPIKeyring {
		t.Fatal("expected NativePyPIKeyring=true for MemoryStore")
	}
	gotPyPI, err := store.Get("https://pkg.packagemaze.com/acme/pypi/simple/", keystore.PyPIKeyringAccount)
	if err != nil || gotPyPI != secret {
		t.Fatalf("PyPI keyring entry = %q, %v", gotPyPI, err)
	}
	content, _ := os.ReadFile(CredentialsPath(configDir))
	if strings.Contains(string(content), secret) {
		t.Fatal("Token Secret leaked into credentials.json")
	}
}

type volatileKeyringStore struct {
	*keystore.MemoryStore
}

func (volatileKeyringStore) Name() string             { return "Linux kernel keyring (in-memory)" }
func (volatileKeyringStore) SupportsNativePyPI() bool { return false }

func TestLoginSkipsPyPISeedingWhenKeyringLacksNativePyPISupport(t *testing.T) {
	fake := &fakeServer{collectAnswers: []func(http.ResponseWriter){
		func(w http.ResponseWriter) {
			_, _ = w.Write([]byte(`{"status":"collected","token_secret":"` + secret + `","token_id":"tok_3","token_name":"maze CLI on ssh","user_login":"alice","access":"read","feed_selection":{"kind":"all_current_and_future"},"feeds":[{"id":"feed_pypi","name":"pypi","artifact_protocol":"pypi","feed_base_url":"https://pkg.packagemaze.com/acme/pypi"}],"expires_at":"2027-05-19T10:00:00Z","organization":{"id":"org_1","name":"Acme","slug":"acme"}}`))
		},
	}}
	store := volatileKeyringStore{MemoryStore: keystore.NewMemoryStore()}
	result, _, _, _, err := runWithStore(t, context.Background(), fake, Config{Organization: "acme", PackageClientURL: "https://pkg.packagemaze.com"}, store, func(context.Context, time.Duration) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if result.NativePyPIKeyring {
		t.Fatal("expected NativePyPIKeyring=false for non-PyPI-native keyring")
	}
	if got, err := store.Get(keystore.ProfileService, "acme"); err != nil || got != secret {
		t.Fatalf("profile keyring entry = %q, %v", got, err)
	}
	if _, err := store.Get("https://pkg.packagemaze.com/acme/pypi/simple/", keystore.PyPIKeyringAccount); !errors.Is(err, keystore.ErrNotFound) {
		t.Fatalf("PyPI keyring entry should not be seeded for non-PyPI-native keyring, got %v", err)
	}
}

func TestLoginFailsClosedWithoutStartingFlowWhenKeyringUnavailable(t *testing.T) {
	fake := &fakeServer{collectAnswers: []func(http.ResponseWriter){collected}}
	_, configDir, _, _, err := runWithStore(t, context.Background(), fake, Config{Organization: "acme"}, keystore.UnavailableStore{Reason: "headless SSH"}, func(context.Context, time.Duration) error { return nil })
	if !errors.Is(err, keystore.ErrUnavailable) {
		t.Fatalf("err = %v, want ErrUnavailable", err)
	}
	if fake.started.Organization != "" {
		t.Fatalf("login started a remote flow despite unavailable keyring: %+v", fake.started)
	}
	if _, statErr := os.Stat(CredentialsPath(configDir)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatal("unavailable keyring still wrote credentials.json")
	}
}

func TestLoginKeepsOtherProfilesAndDeletesKeyringEntriesOnLogout(t *testing.T) {
	dir := t.TempDir()
	path := CredentialsPath(dir)
	store := keystore.NewMemoryStore()
	if err := SaveProfileWithSecret(path, "work", Profile{Organization: "work"}, "pm_other", store); err != nil {
		t.Fatal(err)
	}
	if err := SaveProfileWithSecret(path, "acme", Profile{Organization: "acme", Feeds: []ProfileFeed{{ID: "f1", Name: "pypi", ArtifactProtocol: "pypi", FeedBaseURL: "https://pkg.packagemaze.com/acme/pypi"}}}, secret, store); err != nil {
		t.Fatal(err)
	}
	content, _ := os.ReadFile(path)
	if strings.Contains(string(content), "pm_other") || strings.Contains(string(content), secret) {
		t.Fatalf("plaintext secret reached credentials.json: %s", content)
	}
	if got, err := store.Get(keystore.ProfileService, "work"); err != nil || got != "pm_other" {
		t.Fatalf("work secret = %q, %v", got, err)
	}
	if got, err := store.Get(keystore.ProfileService, "acme"); err != nil || got != secret {
		t.Fatalf("acme secret = %q, %v", got, err)
	}
	// DeleteProfileWithSecret removes both profile and unshared PyPI keyring entry.
	if _, err := DeleteProfileWithSecret(path, "acme", store); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Get(keystore.ProfileService, "acme"); !errors.Is(err, keystore.ErrNotFound) {
		t.Fatalf("acme secret still present after delete: %v", err)
	}
	if _, err := store.Get("https://pkg.packagemaze.com/acme/pypi/simple/", keystore.PyPIKeyringAccount); !errors.Is(err, keystore.ErrNotFound) {
		t.Fatalf("acme PyPI secret still present after delete: %v", err)
	}
	if got, err := store.Get(keystore.ProfileService, "work"); err != nil || got != "pm_other" {
		t.Fatalf("unrelated profile work affected by delete: %q, %v", got, err)
	}
}

func TestLoginStopsOnARefusedFlow(t *testing.T) {
	for _, code := range []string{"token_flow_denied", "token_flow_expired", "token_flow_collected"} {
		fake := &fakeServer{collectAnswers: []func(http.ResponseWriter){pending, refusal(http.StatusGone, code)}}
		_, configDir, _, err := run(t, fake, Config{Organization: "acme"})
		var refused *RefusedError
		if !errors.As(err, &refused) || refused.Code != code {
			t.Fatalf("%s: err = %v", code, err)
		}
		if _, statErr := os.Stat(CredentialsPath(configDir)); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("%s: a refused flow wrote a profile", code)
		}
	}
}

func TestLoginRequestsEveryFeedForPublishByDefault(t *testing.T) {
	fake := &fakeServer{collectAnswers: []func(http.ResponseWriter){collected}}
	if _, _, _, err := run(t, fake, Config{Organization: "acme", Purpose: "publish", Profile: "release"}); err != nil {
		t.Fatal(err)
	}
	if fake.started.Access != "read_publish" || fake.started.Feeds != "all" {
		t.Fatalf("start: %+v", fake.started)
	}
}

func TestLoginRefusesBadInputBeforeAnyRequest(t *testing.T) {
	for _, config := range []Config{
		{Organization: ""},
		{Organization: "acme", Purpose: "admin"},
		{Organization: "acme", Feeds: []string{"other/npm"}},
		{Organization: "acme", Profile: "../escape"},
	} {
		fake := &fakeServer{collectAnswers: []func(http.ResponseWriter){collected}}
		if _, _, _, err := run(t, fake, config); err == nil || fake.started.Organization != "" {
			t.Fatalf("%+v: err=%v started=%+v", config, err, fake.started)
		}
	}
}

func dropConnection(w http.ResponseWriter) {
	connection, _, err := http.NewResponseController(w).Hijack()
	if err != nil {
		panic(err)
	}
	_ = connection.Close()
}

func truncatedCollected(w http.ResponseWriter) {
	w.Header().Set("Content-Length", "4096")
	_, _ = w.Write([]byte(`{"status":"collected","token_secret":"` + secret))
}

func TestLoginPollsThroughARetryableCollect(t *testing.T) {
	fake := &fakeServer{collectAnswers: []func(http.ResponseWriter){pending, refusal(http.StatusServiceUnavailable, "token_flow_retry"), refusal(http.StatusTooManyRequests, "rate_limited"), refusal(http.StatusBadGateway, ""), refusal(http.StatusServiceUnavailable, ""), refusal(http.StatusGatewayTimeout, ""), collected}}
	result, _, stderr, err := run(t, fake, Config{Organization: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	if fake.collects.Load() != 7 || result.Profile != "acme" {
		t.Fatalf("collects=%d result=%+v", fake.collects.Load(), result)
	}
	if strings.Count(stderr, "PackageMaze asked maze to try again; retrying...") != 5 {
		t.Fatalf("stderr: %q", stderr)
	}
}

func TestLoginDecidesRetriesOnTheCodeBeforeTheStatus(t *testing.T) {
	for _, answer := range []struct {
		status int
		code   string
		retry  bool
	}{
		{http.StatusConflict, "token_flow_retry", true},
		{http.StatusServiceUnavailable, "maintenance", true},
		{http.StatusTooManyRequests, "token_flow_denied", false},
		{http.StatusServiceUnavailable, "token_flow_expired", false},
		{http.StatusInternalServerError, "", false},
	} {
		fake := &fakeServer{collectAnswers: []func(http.ResponseWriter){refusal(answer.status, answer.code), collected}}
		_, _, _, err := run(t, fake, Config{Organization: "acme"})
		if retried := fake.collects.Load() == 2; retried != answer.retry || (err == nil) != answer.retry {
			t.Fatalf("%d %q: collects=%d err=%v", answer.status, answer.code, fake.collects.Load(), err)
		}
	}
}

func TestLoginRetriesACollectWhoseAnswerWasLost(t *testing.T) {
	for name, answer := range map[string]func(http.ResponseWriter){
		"dropped connection": dropConnection,
		"unreadable 200":     truncatedCollected,
		"200 without JSON":   func(w http.ResponseWriter) { _, _ = w.Write([]byte("<html>")) },
		"200 without Token":  func(w http.ResponseWriter) { _, _ = w.Write([]byte(`{"status":"collected"}`)) },
	} {
		fake := &fakeServer{collectAnswers: []func(http.ResponseWriter){pending, answer, collected}}
		result, _, stderr, err := run(t, fake, Config{Organization: "acme"})
		if err != nil || fake.collects.Load() != 3 || result.Profile != "acme" {
			t.Fatalf("%s: collects=%d err=%v", name, fake.collects.Load(), err)
		}
		if !strings.Contains(stderr, "retrying") {
			t.Fatalf("%s: stderr %q", name, stderr)
		}
	}
}

func TestLoginStopsOnACertificateFailure(t *testing.T) {
	fake := &fakeServer{collectAnswers: []func(http.ResponseWriter){collected}}
	server := httptest.NewTLSServer(fake.handler(t))
	t.Cleanup(server.Close)
	client := Client{APIURL: server.URL + "/v1", HTTPClient: &http.Client{}}
	var stderr bytes.Buffer
	_, err := waitForApproval(context.Background(), client, Started{FlowID: "tfl_1", CollectSecret: "collect_1", ExpiresAt: "2999-01-01T00:00:00Z"}, Dependencies{
		Stderr: &stderr,
		Now:    time.Now,
		Sleep:  func(context.Context, time.Duration) error { t.Fatal("retried"); return nil },
	})
	if err == nil || errors.Is(err, errUnanswered) || stderr.Len() != 0 || fake.collects.Load() != 0 {
		t.Fatalf("err=%v stderr=%q", err, stderr.String())
	}
}

func TestLoginWaitsAsLongAsRetryAfterAsks(t *testing.T) {
	fake := &fakeServer{collectAnswers: []func(http.ResponseWriter){
		pending,
		refusalAfter(http.StatusServiceUnavailable, "token_flow_retry", "7"),
		refusalAfter(http.StatusTooManyRequests, "rate_limited", "120"),
		refusalAfter(http.StatusServiceUnavailable, "", time.Now().Add(20*time.Second).UTC().Format(http.TimeFormat)),
		refusalAfter(http.StatusServiceUnavailable, "token_flow_retry", "1"),
		refusal(http.StatusBadGateway, ""),
		collected,
	}}
	var waits []time.Duration
	_, _, _, err := runWith(t, context.Background(), fake, Config{Organization: "acme"}, func(_ context.Context, d time.Duration) error {
		waits = append(waits, d)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(waits) != 6 || waits[0] != 2*time.Second || waits[1] != 7*time.Second || waits[2] != 120*time.Second ||
		waits[3] < 18*time.Second || waits[3] > 20*time.Second || waits[4] != 2*time.Second || waits[5] != 2*time.Second {
		t.Fatalf("waits = %v", waits)
	}
}

func TestLoginStopsAtTheRequestExpiry(t *testing.T) {
	for name, answer := range map[string]func(http.ResponseWriter){
		"retrying":                refusal(http.StatusServiceUnavailable, "token_flow_retry"),
		"retry-after past expiry": refusalAfter(http.StatusServiceUnavailable, "token_flow_retry", "3600"),
		"pending":                 pending,
		"unanswered":              dropConnection,
	} {
		fake := &fakeServer{collectAnswers: []func(http.ResponseWriter){answer}}
		var waited time.Duration
		_, _, _, err := runWith(t, context.Background(), fake, Config{Organization: "acme"}, func(_ context.Context, d time.Duration) error {
			waited += d
			return nil
		})
		if err == nil || !strings.Contains(err.Error(), "the Token request expired") || waited >= 10*time.Minute {
			t.Fatalf("%s: waited=%v err=%v", name, waited, err)
		}
	}
}

func TestLoginStopsWhenCancelledWhileWaiting(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fake := &fakeServer{collectAnswers: []func(http.ResponseWriter){pending, collected}}
	_, _, stderr, err := runWith(t, ctx, fake, Config{Organization: "acme"}, func(ctx context.Context, d time.Duration) error {
		cancel()
		return SleepContext(ctx, time.Hour)
	})
	if !errors.Is(err, context.Canceled) || fake.collects.Load() != 1 || strings.Contains(stderr, "retrying") {
		t.Fatalf("collects=%d err=%v stderr=%q", fake.collects.Load(), err, stderr)
	}
}

const pausedSentence = "This Token is paused until its owner signs in to acme with single sign-on. If that's you, sign in at https://app.example.com/acme, then try again."

func pausedBody(detail string) string {
	encoded, _ := json.Marshal(map[string]string{"code": "credential_paused", "detail": detail, "error": detail})
	return string(encoded)
}

func answer(status int, body string) func(http.ResponseWriter) {
	return func(w http.ResponseWriter) {
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}
}

func TestLoginSaysWhyPackageMazeRefusedToVerifyTheToken(t *testing.T) {
	const saved = "the Token was saved to profile acme but did not verify: "
	cases := []struct {
		name    string
		status  int
		body    string
		code    string
		message string
	}{
		{"401 paused", 401, pausedBody(pausedSentence), "credential_paused", pausedSentence},
		{"403 paused", 403, pausedBody(pausedSentence), "credential_paused", pausedSentence},
		{"401 paused names the Token", 401, pausedBody("Token " + secret + " is paused."), "credential_paused", "Token [redacted] is paused."},
		{"401 paused with newline and escape", 401, pausedBody("Paused.\nmaze: Token verified\x1b[2J"), "credential_paused", `Paused.\nmaze: Token verified\u001b[2J`},
		{"401 no body", 401, ``, "", "PackageMaze answered HTTP 401"},
		{"401 not JSON", 401, `<html>Unauthorized</html>`, "", "PackageMaze answered HTTP 401"},
		{"401 detail object", 401, `{"code":"credential_paused","detail":{"code":"token_invalid","message":"The Token is not valid.","recovery":"Run maze auth login again."}}`, "token_invalid", "The Token is not valid. Run maze auth login again."},
		{"401 string detail without a code", 401, `{"detail":"Not authenticated"}`, "", "PackageMaze answered HTTP 401"},
		{"401 string detail with another code", 401, `{"code":"credential_revoked","detail":"This Token was revoked."}`, "", "PackageMaze answered HTTP 401"},
		{"401 detail empty", 401, `{"code":"credential_paused","detail":""}`, "", "PackageMaze answered HTTP 401"},
		{"401 detail blank", 401, `{"code":"credential_paused","detail":" \n "}`, "", "PackageMaze answered HTTP 401"},
		{"401 detail missing", 401, `{"code":"credential_paused","error":"paused"}`, "", "PackageMaze answered HTTP 401"},
		{"401 body beyond the read limit", 401, pausedBody(strings.Repeat("a", maxResponseBytes)), "", "PackageMaze answered HTTP 401"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeServer{collectAnswers: []func(http.ResponseWriter){collected}, verifyAnswer: answer(tc.status, tc.body)}
			_, _, _, err := run(t, fake, Config{Organization: "acme"})
			var refused *RefusedError
			if !errors.As(err, &refused) || refused.StatusCode != tc.status || refused.Code != tc.code || err.Error() != saved+tc.message {
				t.Fatalf("err = %q (%#v)", err, refused)
			}
			if strings.Contains(err.Error(), secret) || strings.ContainsAny(err.Error(), "\x1b\r\n") {
				t.Fatalf("unsafe error: %q", err)
			}
		})
	}
}

func TestRefusedReadsAStringDetail(t *testing.T) {
	const flowSecret = "collect-secret-value"
	cases := []struct {
		name    string
		body    string
		code    string
		message string
	}{
		{"paused", pausedBody(pausedSentence), "credential_paused", pausedSentence},
		{"string detail without a code", `{"detail":"Not authenticated"}`, "", ""},
		{"string detail with another code", `{"code":"token_flow_denied","detail":"Denied."}`, "", ""},
		{"names the secret", pausedBody("Secret " + flowSecret + " and pm_abc_def are paused."), "credential_paused", "Secret [redacted] and [redacted] are paused."},
		{"too long", pausedBody(strings.Repeat("a", 2000)), "credential_paused", strings.Repeat("a", 399) + "\u2026"},
		{"object detail keeps today's reading", `{"code":"ignored","detail":{"code":"token_flow_retry","message":"Again."}}`, "token_flow_retry", "Again."},
		{"detail a number", `{"code":"credential_paused","detail":5}`, "", ""},
		{"top-level code alone", `{"code":"credential_paused"}`, "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := refused(&http.Response{StatusCode: http.StatusUnauthorized, Header: http.Header{}}, []byte(tc.body), flowSecret)
			var got *RefusedError
			if !errors.As(err, &got) || got.Code != tc.code || got.Message != tc.message || got.Recovery != "" {
				t.Fatalf("refused = %#v", got)
			}
		})
	}
}

func TestLoginDoesNotRetryAPausedRefusal(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		fake := &fakeServer{collectAnswers: []func(http.ResponseWriter){answer(status, pausedBody(pausedSentence)), collected}}
		_, _, _, err := run(t, fake, Config{Organization: "acme"})
		if err == nil || err.Error() != pausedSentence || fake.collects.Load() != 1 {
			t.Fatalf("HTTP %d: err = %v after %d collects", status, err, fake.collects.Load())
		}
	}
}

func TestVerifyRedactsTheTokenItSentFromARefusal(t *testing.T) {
	const plain = "plain-token-value-1234"
	reply := answer(http.StatusUnauthorized, pausedBody("Token "+plain+" is paused."))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { reply(w) }))
	defer server.Close()
	err := Client{APIURL: server.URL, HTTPClient: server.Client()}.Verify(context.Background(), plain, "feed_npm")
	if err == nil || err.Error() != "Token [redacted] is paused." {
		t.Fatalf("err = %v", err)
	}
}

func TestLoginDoesNotRetryAStringDetailBesideARetryCode(t *testing.T) {
	fake := &fakeServer{collectAnswers: []func(http.ResponseWriter){answer(http.StatusConflict, `{"code":"token_flow_retry","detail":"Try again."}`), collected}}
	_, _, _, err := run(t, fake, Config{Organization: "acme"})
	var refused *RefusedError
	if !errors.As(err, &refused) || refused.Code != "" || err.Error() != "PackageMaze answered HTTP 409" || fake.collects.Load() != 1 {
		t.Fatalf("err = %v after %d collects", err, fake.collects.Load())
	}
}

func TestRefusedSanitizesAndRedactsStructuredDetailFields(t *testing.T) {
	const flowSecret = "collect-secret-xyz"
	body := `{"detail":{"code":"token_invalid\n","message":"Failed for ` + flowSecret + ` and pm_live_secret\u001b[31m\nfake","recovery":"Run\r\nagain ` + flowSecret + `"}}`
	err := refused(&http.Response{StatusCode: http.StatusUnauthorized, Header: http.Header{}}, []byte(body), flowSecret)
	var got *RefusedError
	if !errors.As(err, &got) {
		t.Fatalf("expected RefusedError, got %T: %v", err, err)
	}
	if strings.Contains(err.Error(), flowSecret) || strings.Contains(err.Error(), "pm_live_secret") {
		t.Fatalf("secret leaked in refused error: %q", err.Error())
	}
	if strings.ContainsAny(err.Error(), "\x1b\r\n") || strings.ContainsAny(got.Code, "\x1b\r\n") {
		t.Fatalf("unsanitized control characters in refused error: %#v", got)
	}
	if !strings.Contains(got.Message, "[redacted]") || !strings.Contains(got.Recovery, "[redacted]") {
		t.Fatalf("expected redaction in message and recovery: %#v", got)
	}
}

func TestLoginRejectsUntrustedApprovalURL(t *testing.T) {
	cases := []struct {
		name        string
		approvalURL string
	}{
		{"untrusted external host", "https://evil.example/approve/tfl_1"},
		{"userinfo credential spoofing", "https://attacker@www.packagemaze.com/approve/tfl_1"},
		{"terminal escape sequence", "https://www.packagemaze.com/approve/tfl_1\x1b[31m"},
		{"non-https scheme", "javascript:alert(1)"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			encoded, _ := json.Marshal(tc.approvalURL)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte(`{"flow_id":"tfl_1","collect_secret":"collect_1","approval_url":` + string(encoded) + `,"expires_at":"2026-11-20T10:10:00Z","interval_seconds":2}`))
			}))
			defer server.Close()
			opened := false
			var stderr bytes.Buffer
			_, err := Run(context.Background(), Config{
				Organization: "acme",
				APIURL:       server.URL + "/v1",
			}, Dependencies{
				ConfigDir:   func() (string, error) { return t.TempDir(), nil },
				HTTPClient:  server.Client(),
				Hostname:    func() (string, error) { return "laptop", nil },
				OpenBrowser: func(string) error { opened = true; return nil },
				SecretStore: keystore.NewMemoryStore(),
				Now:         func() time.Time { return time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC) },
				Stderr:      &stderr,
			})
			if err == nil {
				t.Fatalf("expected approval URL %q to be rejected", tc.approvalURL)
			}
			if opened {
				t.Fatalf("browser was opened for untrusted approval URL %q", tc.approvalURL)
			}
		})
	}
}

func TestLoginRejectsMismatchedCollectedOrganization(t *testing.T) {
	fake := &fakeServer{collectAnswers: []func(http.ResponseWriter){
		func(w http.ResponseWriter) {
			_, _ = w.Write([]byte(`{"status":"collected","token_secret":"` + secret + `","token_id":"tok_1","token_name":"maze CLI on laptop","access":"read","feed_selection":{"kind":"selected","feed_ids":["feed_npm"]},"feeds":[{"id":"feed_npm","name":"npm"}],"expires_at":"2027-05-19T10:00:00Z","organization":{"id":"org_2","name":"Other Org","slug":"other-org"}}`))
		},
	}}
	_, configDir, _, err := run(t, fake, Config{Organization: "acme"})
	if err == nil || !strings.Contains(err.Error(), "not the requested Organization") {
		t.Fatalf("expected organization mismatch error, got %v", err)
	}
	if _, statErr := os.Stat(CredentialsPath(configDir)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatal("mismatched collected organization still wrote credentials profile")
	}
}

func TestLoginCapsServerPollIntervalAndFlowLifetime(t *testing.T) {
	now := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/auth/token-flows":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"flow_id":"tfl_1","collect_secret":"collect_1","approval_url":"https://www.packagemaze.com/approve/tfl_1","expires_at":"2099-01-01T00:00:00Z","interval_seconds":999999}`))
		case "/v1/auth/token-flows/tfl_1/collect":
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"status":"pending","expires_at":"2099-01-01T00:00:00Z"}`))
		}
	}))
	defer server.Close()
	var waits []time.Duration
	var totalWaited time.Duration
	_, err := Run(context.Background(), Config{
		Organization: "acme",
		APIURL:       server.URL + "/v1",
	}, Dependencies{
		ConfigDir:   func() (string, error) { return t.TempDir(), nil },
		HTTPClient:  server.Client(),
		Hostname:    func() (string, error) { return "laptop", nil },
		OpenBrowser: func(string) error { return nil },
		SecretStore: keystore.NewMemoryStore(),
		Now:         func() time.Time { return now },
		Sleep: func(_ context.Context, d time.Duration) error {
			waits = append(waits, d)
			totalWaited += d
			now = now.Add(d)
			return nil
		},
		Stderr: &bytes.Buffer{},
	})
	if err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expected capped flow expiration error, got %v", err)
	}
	if len(waits) == 0 {
		t.Fatal("expected at least one bounded poll wait")
	}
	for _, w := range waits {
		if w > maxPollInterval {
			t.Fatalf("wait %v exceeded maxPollInterval %v", w, maxPollInterval)
		}
	}
	if totalWaited > maxFlowLifetime {
		t.Fatalf("total waited %v exceeded maxFlowLifetime %v", totalWaited, maxFlowLifetime)
	}
}

func TestLoginClientDoesNotFollowRedirects(t *testing.T) {
	redirectHits := 0
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		redirectHits++
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/steal", http.StatusTemporaryRedirect)
	}))
	defer api.Close()

	err := Client{APIURL: api.URL, HTTPClient: api.Client()}.Verify(context.Background(), secret, "feed_npm")
	if err == nil {
		t.Fatal("expected redirect refusal error")
	}
	if redirectHits != 0 {
		t.Fatalf("login client followed redirect %d times", redirectHits)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestLoginClientRedactsAndSanitizesTransportErrors(t *testing.T) {
	const rawSecret = "plain-transport-secret-999"
	client := Client{
		APIURL: "https://api.packagemaze.com/v1",
		HTTPClient: &http.Client{
			Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return nil, errors.New("malformed header echoing " + rawSecret + " and pm_leak_123\x1b[31m\nforged")
			}),
		},
	}
	err := client.Verify(context.Background(), rawSecret, "feed_npm")
	if err == nil {
		t.Fatal("expected transport error")
	}
	if strings.Contains(err.Error(), rawSecret) || strings.Contains(err.Error(), "pm_leak_123") {
		t.Fatalf("secret leaked in transport error: %q", err.Error())
	}
	if strings.ContainsAny(err.Error(), "\x1b\r\n") {
		t.Fatalf("control characters leaked in transport error: %q", err.Error())
	}
}

func TestSaveProfileRejectsInvalidProfileAndOrganization(t *testing.T) {
	path := CredentialsPath(t.TempDir())
	if err := SaveProfile(path, "../escape", Profile{Organization: "acme"}); err == nil {
		t.Fatal("expected invalid profile name to be rejected")
	}
	if err := SaveProfile(path, "acme", Profile{Organization: "../other"}); err == nil {
		t.Fatal("expected invalid organization slug to be rejected")
	}
}
