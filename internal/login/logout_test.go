package login

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/packagemaze/maze-cli/internal/keystore"
	"github.com/packagemaze/maze-cli/internal/version"
)

func httpResponse(status int, body string, headers map[string]string) *http.Response {
	h := make(http.Header)
	for k, v := range headers {
		h.Set(k, v)
	}
	return &http.Response{
		StatusCode: status,
		Header:     h,
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func TestClientRevokeSendsBearerPostAndParsesResponse(t *testing.T) {
	const tok = "pm_live_self_revoke_secret"
	var gotMethod, gotURL, gotAuth, gotAccept, gotClientVer, gotContentType, gotBody string
	client := Client{
		APIURL: "https://api.packagemaze.com/v1/",
		HTTPClient: &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				gotMethod = r.Method
				gotURL = r.URL.String()
				gotAuth = r.Header.Get("Authorization")
				gotAccept = r.Header.Get("Accept")
				gotClientVer = r.Header.Get(version.PackageMazeClientVersionHeader)
				gotContentType = r.Header.Get("Content-Type")
				if r.Body != nil {
					b, _ := io.ReadAll(r.Body)
					gotBody = string(b)
				}
				return httpResponse(http.StatusOK, `{"status":"revoked","token_id":"tok_123","revoked_at":"2026-12-25T22:47:00Z"}`, nil), nil
			}),
		},
	}

	revoked, err := client.Revoke(context.Background(), tok)
	if err != nil {
		t.Fatalf("Revoke returned error: %v", err)
	}
	if gotMethod != http.MethodPost {
		t.Fatalf("method = %q, want POST", gotMethod)
	}
	if gotURL != "https://api.packagemaze.com/v1/auth/token/revoke" {
		t.Fatalf("url = %q", gotURL)
	}
	if gotAuth != "Bearer "+tok {
		t.Fatalf("Authorization header = %q", gotAuth)
	}
	if gotAccept != "application/json" {
		t.Fatalf("Accept = %q", gotAccept)
	}
	if gotClientVer != version.PackageMazeClientVersion() {
		t.Fatalf("client version header = %q", gotClientVer)
	}
	if gotContentType != "" || gotBody != "" {
		t.Fatalf("expected empty body without Content-Type, got Content-Type=%q body=%q", gotContentType, gotBody)
	}
	if revoked.Status != "revoked" || revoked.TokenID != "tok_123" || revoked.RevokedAt != "2026-12-25T22:47:00Z" {
		t.Fatalf("revoked = %+v", revoked)
	}
}

func TestClientRevokeAccepts204NoContent(t *testing.T) {
	client := Client{
		APIURL: "https://api.packagemaze.com/v1",
		HTTPClient: &http.Client{
			Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return httpResponse(http.StatusNoContent, "", nil), nil
			}),
		},
	}
	revoked, err := client.Revoke(context.Background(), "pm_tok_204")
	if err != nil || revoked.Status != "revoked" {
		t.Fatalf("Revoke(204) = %+v, %v", revoked, err)
	}
}

func TestClientRevokeRejectsUnconfirmed200Body(t *testing.T) {
	for _, body := range []string{`<html>login</html>`, `{"status":"ok"}`, `{}`} {
		client := Client{
			APIURL: "https://api.packagemaze.com/v1",
			HTTPClient: &http.Client{
				Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
					return httpResponse(http.StatusOK, body, nil), nil
				}),
			},
		}
		if _, err := client.Revoke(context.Background(), "pm_tok_bad200"); !errors.Is(err, errUnanswered) {
			t.Fatalf("body=%q: err=%v, want errUnanswered", body, err)
		}
	}
}

func TestClientRevokeRefusesRedirectsAndRedactsSecret(t *testing.T) {
	const tok = "pm_never_redirect_this_secret"
	calls := 0
	client := Client{
		APIURL: "https://api.packagemaze.com/v1",
		HTTPClient: &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				return httpResponse(http.StatusFound, `{"detail":"moved `+tok+`"}`, map[string]string{
					"Location": "http://attacker.example/steal",
				}), nil
			}),
		},
	}
	_, err := client.Revoke(context.Background(), tok)
	if calls != 1 {
		t.Fatalf("redirect was followed: calls=%d", calls)
	}
	var refused *RefusedError
	if !errors.As(err, &refused) || refused.StatusCode != http.StatusFound {
		t.Fatalf("err = %v, want 302 RefusedError", err)
	}
	if strings.Contains(err.Error(), tok) {
		t.Fatalf("Token Secret leaked in error: %q", err.Error())
	}
}

func TestClientRevokeHandles429AndRedactsSecretFromRefusals(t *testing.T) {
	const tok = "pm_secret_in_429_body"
	client := Client{
		APIURL: "https://api.packagemaze.com/v1",
		HTTPClient: &http.Client{
			Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return httpResponse(http.StatusTooManyRequests, `{"detail":"Token authentication is temporarily limited for `+tok+`."}`, map[string]string{
					"Retry-After": "30",
				}), nil
			}),
		},
	}
	_, err := client.Revoke(context.Background(), tok)
	var refused *RefusedError
	if !errors.As(err, &refused) || refused.StatusCode != http.StatusTooManyRequests || refused.RetryAfter != 30*time.Second {
		t.Fatalf("err = %#v, want 429 RefusedError with RetryAfter=30s", err)
	}
	if strings.Contains(err.Error(), tok) {
		t.Fatalf("Token Secret leaked in 429 error: %q", err.Error())
	}

	structuredClient := Client{
		APIURL: "https://api.packagemaze.com/v1",
		HTTPClient: &http.Client{
			Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return httpResponse(http.StatusUnauthorized, `{"detail":{"code":"invalid_token","message":"Rejected `+tok+`","recovery":"Retry without `+tok+`"}}`, nil), nil
			}),
		},
	}
	_, err = structuredClient.Revoke(context.Background(), tok)
	if err == nil || strings.Contains(err.Error(), tok) || !strings.Contains(err.Error(), "[redacted]") {
		t.Fatalf("expected redacted structured refusal, got %v", err)
	}
}

func TestClientRevokeRedactsSecretFromTransportError(t *testing.T) {
	const tok = "pm_secret_in_transport_err"
	client := Client{
		APIURL: "https://api.packagemaze.com/v1",
		HTTPClient: &http.Client{
			Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return nil, errors.New("dial failed with header Bearer " + tok)
			}),
		},
	}
	_, err := client.Revoke(context.Background(), tok)
	if err == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(err.Error(), tok) {
		t.Fatalf("Token Secret leaked in transport error: %q", err.Error())
	}
}

func TestLogoutProfileRevokesAndRemovesLocalCredentials(t *testing.T) {
	dir := t.TempDir()
	path := CredentialsPath(dir)
	store := keystore.NewMemoryStore()
	now := time.Date(2026, 12, 25, 22, 0, 0, 0, time.UTC)

	if err := SaveProfileWithSecret(path, "other", Profile{
		APIURL:       "https://api.packagemaze.com/v1",
		Organization: "other",
		Feeds:        []ProfileFeed{{ID: "f_shared", Name: "shared", ArtifactProtocol: "pypi", FeedBaseURL: "https://pkg.packagemaze.com/shared/pypi"}},
		ExpiresAt:    now.Add(time.Hour).Format(time.RFC3339),
	}, "pm_other_secret", store); err != nil {
		t.Fatal(err)
	}
	if err := SaveProfileWithSecret(path, "acme", Profile{
		APIURL:       "https://api.packagemaze.com/v1",
		Organization: "acme",
		TokenID:      "tok_acme",
		Feeds: []ProfileFeed{
			{ID: "f_pypi", Name: "pypi", ArtifactProtocol: "pypi", FeedBaseURL: "https://pkg.packagemaze.com/acme/pypi"},
			{ID: "f_shared", Name: "shared", ArtifactProtocol: "pypi", FeedBaseURL: "https://pkg.packagemaze.com/shared/pypi"},
		},
		ExpiresAt: now.Add(time.Hour).Format(time.RFC3339),
	}, "pm_acme_secret", store); err != nil {
		t.Fatal(err)
	}

	var gotAuth string
	res, err := LogoutProfile(context.Background(), path, "acme", LogoutOptions{
		SecretStore: store,
		Now:         func() time.Time { return now },
		HTTPClient: &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				gotAuth = r.Header.Get("Authorization")
				return httpResponse(http.StatusOK, `{"status":"revoked","token_id":"tok_acme","revoked_at":"2026-12-25T22:00:01Z"}`, nil), nil
			}),
		},
	})
	if err != nil {
		t.Fatalf("LogoutProfile failed: %v", err)
	}
	if gotAuth != "Bearer pm_acme_secret" {
		t.Fatalf("Authorization = %q", gotAuth)
	}
	if res.RevokeState != RevokeStateRevoked || res.Profile != "acme" || res.Organization != "acme" || res.TokenID != "tok_acme" {
		t.Fatalf("result = %+v", res)
	}
	if _, err := store.Get(keystore.ProfileService, "acme"); !errors.Is(err, keystore.ErrNotFound) {
		t.Fatalf("acme secret still in keyring: %v", err)
	}
	if _, err := store.Get("https://pkg.packagemaze.com/acme/pypi/simple/", keystore.PyPIKeyringAccount); !errors.Is(err, keystore.ErrNotFound) {
		t.Fatalf("unshared PyPI secret still in keyring: %v", err)
	}
	if _, err := store.Get("https://pkg.packagemaze.com/shared/pypi/simple/", keystore.PyPIKeyringAccount); err != nil {
		t.Fatalf("shared PyPI secret should remain for other profile: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
		t.Fatalf("credentials.json permissions %v are too broad", info.Mode().Perm())
	}
	profiles, err := LoadProfiles(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := profiles["acme"]; exists {
		t.Fatal("acme profile still present in credentials.json")
	}
	if _, exists := profiles["other"]; !exists {
		t.Fatal("unrelated profile other was removed")
	}
}

func TestLogoutProfileClassifiesErrorsAndStillDeletesLocalCredentials(t *testing.T) {
	now := time.Date(2026, 12, 25, 22, 0, 0, 0, time.UTC)

	tests := []struct {
		name                   string
		apiURL                 string
		allowInsecureLocalhost bool
		expiresAt              time.Time
		dropKeyringSecret      bool
		transport              roundTripFunc
		wantState              RevokeState
		wantLocallyExpired     bool
		wantHTTPCalls          int
	}{
		{
			name:      "already revoked or expired 401 invalid_token",
			apiURL:    "https://api.packagemaze.com/v1",
			expiresAt: now.Add(time.Hour),
			transport: func(*http.Request) (*http.Response, error) {
				return httpResponse(http.StatusUnauthorized, `{"detail":{"code":"invalid_token","message":"PackageMaze rejected this Token.","recovery":"It may already be revoked, expired, invalid, or not eligible for self-revocation."}}`, nil), nil
			},
			wantState:     RevokeStateRejected,
			wantHTTPCalls: 1,
		},
		{
			name:      "401 token_required treated as failure",
			apiURL:    "https://api.packagemaze.com/v1",
			expiresAt: now.Add(time.Hour),
			transport: func(*http.Request) (*http.Response, error) {
				return httpResponse(http.StatusUnauthorized, `{"detail":{"code":"token_required","message":"A PackageMaze Token is required."}}`, nil), nil
			},
			wantState:     RevokeStateFailed,
			wantHTTPCalls: 1,
		},
		{
			name:      "404 unsupported endpoint",
			apiURL:    "https://api.packagemaze.com/v1",
			expiresAt: now.Add(time.Hour),
			transport: func(*http.Request) (*http.Response, error) {
				return httpResponse(http.StatusNotFound, `{"detail":"Not found"}`, nil), nil
			},
			wantState:     RevokeStateUnsupported,
			wantHTTPCalls: 1,
		},
		{
			name:      "405 method not allowed treated as unsupported",
			apiURL:    "https://api.packagemaze.com/v1",
			expiresAt: now.Add(time.Hour),
			transport: func(*http.Request) (*http.Response, error) {
				return httpResponse(http.StatusMethodNotAllowed, "", nil), nil
			},
			wantState:     RevokeStateUnsupported,
			wantHTTPCalls: 1,
		},
		{
			name:      "network offline error",
			apiURL:    "https://api.packagemaze.com/v1",
			expiresAt: now.Add(-time.Minute),
			transport: func(*http.Request) (*http.Response, error) {
				return nil, errors.New("dial tcp: no such host")
			},
			wantState:          RevokeStateFailed,
			wantLocallyExpired: true,
			wantHTTPCalls:      1,
		},
		{
			name:      "503 service unavailable",
			apiURL:    "https://api.packagemaze.com/v1",
			expiresAt: now.Add(time.Hour),
			transport: func(*http.Request) (*http.Response, error) {
				return httpResponse(http.StatusServiceUnavailable, `{"detail":{"code":"product_state_unavailable","message":"Service unavailable."}}`, nil), nil
			},
			wantState:     RevokeStateFailed,
			wantHTTPCalls: 1,
		},
		{
			name:              "missing secret in keyring skips HTTP",
			apiURL:            "https://api.packagemaze.com/v1",
			expiresAt:         now.Add(time.Hour),
			dropKeyringSecret: true,
			transport: func(*http.Request) (*http.Response, error) {
				t.Fatal("HTTP should not be called when secret is missing")
				return nil, nil
			},
			wantState:     RevokeStateNoSecret,
			wantHTTPCalls: 0,
		},
		{
			name:      "http localhost rejected without opt-in",
			apiURL:    "http://127.0.0.1:8787/v1",
			expiresAt: now.Add(time.Hour),
			transport: func(*http.Request) (*http.Response, error) {
				t.Fatal("HTTP should not be called over plain http without opt-in")
				return nil, nil
			},
			wantState:     RevokeStateUnsafeURL,
			wantHTTPCalls: 0,
		},
		{
			name:                   "http localhost allowed with opt-in",
			apiURL:                 "http://127.0.0.1:8787/v1",
			allowInsecureLocalhost: true,
			expiresAt:              now.Add(time.Hour),
			transport: func(*http.Request) (*http.Response, error) {
				return httpResponse(http.StatusOK, `{"status":"revoked","token_id":"tok_local"}`, nil), nil
			},
			wantState:     RevokeStateRevoked,
			wantHTTPCalls: 1,
		},
		{
			name:      "saved api_url with query params rejected",
			apiURL:    "https://api.packagemaze.com/v1?x=1",
			expiresAt: now.Add(time.Hour),
			transport: func(*http.Request) (*http.Response, error) {
				t.Fatal("HTTP should not be called for api_url with query string")
				return nil, nil
			},
			wantState:     RevokeStateUnsafeURL,
			wantHTTPCalls: 0,
		},
		{
			name:      "saved api_url with userinfo rejected",
			apiURL:    "https://user:pass@api.packagemaze.com/v1",
			expiresAt: now.Add(time.Hour),
			transport: func(*http.Request) (*http.Response, error) {
				t.Fatal("HTTP should not be called for api_url with credentials")
				return nil, nil
			},
			wantState:     RevokeStateUnsafeURL,
			wantHTTPCalls: 0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := CredentialsPath(dir)
			store := keystore.NewMemoryStore()
			if err := SaveProfileWithSecret(path, "acme", Profile{
				APIURL:       tc.apiURL,
				Organization: "acme",
				ExpiresAt:    tc.expiresAt.Format(time.RFC3339),
			}, "pm_test_logout_tok", store); err != nil {
				t.Fatal(err)
			}
			if tc.dropKeyringSecret {
				if err := store.Delete(keystore.ProfileService, "acme"); err != nil {
					t.Fatal(err)
				}
			}

			calls := 0
			res, err := LogoutProfile(context.Background(), path, "acme", LogoutOptions{
				AllowInsecureLocalhost: tc.allowInsecureLocalhost,
				SecretStore:            store,
				Now:                    func() time.Time { return now },
				HTTPClient: &http.Client{
					Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
						calls++
						return tc.transport(r)
					}),
				},
			})
			if err != nil {
				t.Fatalf("LogoutProfile returned error: %v", err)
			}
			if calls != tc.wantHTTPCalls {
				t.Fatalf("HTTP calls = %d, want %d", calls, tc.wantHTTPCalls)
			}
			if res.RevokeState != tc.wantState {
				t.Fatalf("RevokeState = %q, want %q (detail=%q)", res.RevokeState, tc.wantState, res.RevokeDetail)
			}
			if res.LocallyExpired != tc.wantLocallyExpired {
				t.Fatalf("LocallyExpired = %v, want %v", res.LocallyExpired, tc.wantLocallyExpired)
			}
			if strings.Contains(res.RevokeDetail, "pm_test_logout_tok") {
				t.Fatalf("Token Secret leaked in RevokeDetail: %q", res.RevokeDetail)
			}
			if _, getErr := store.Get(keystore.ProfileService, "acme"); !errors.Is(getErr, keystore.ErrNotFound) {
				t.Fatalf("secret still in keyring after logout: %v", getErr)
			}
			profiles, loadErr := LoadProfiles(path)
			if loadErr != nil || len(profiles) != 0 {
				t.Fatalf("profiles after logout = %+v, %v", profiles, loadErr)
			}
		})
	}
}
