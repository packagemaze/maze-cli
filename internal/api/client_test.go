package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/packagemaze/maze-cli/internal/version"
)

type ciTokenContractFixture struct {
	Request         json.RawMessage `json:"request"`
	Success         json.RawMessage `json:"success"`
	Rejected        json.RawMessage `json:"rejected"`
	ValidationError json.RawMessage `json:"validation_error"`
}

func TestCITokenRequestMatchesPackageMazeContractFixture(t *testing.T) {
	fixture := loadCITokenContractFixture(t)
	var expected map[string]any
	if err := json.Unmarshal(fixture.Request, &expected); err != nil {
		t.Fatalf("decode fixture request: %v", err)
	}

	actualJSON, err := json.Marshal(CITokenRequest{
		Provider:          "manual",
		Feed:              "your-org/npm",
		Purpose:           "install",
		Audience:          "https://api.packagemaze.com",
		OIDCToken:         "fixture-oidc-token",
		SetupInvocationID: "setup-maze_0123456789abcdef0123456789abcdef",
		RetrySecret:       "fixture-retry-secret_0123456789abcdefABCDEF",
	})
	if err != nil {
		t.Fatalf("encode request: %v", err)
	}
	var actual map[string]any
	if err := json.Unmarshal(actualJSON, &actual); err != nil {
		t.Fatalf("decode encoded request: %v", err)
	}
	if !reflect.DeepEqual(actual, expected) {
		t.Fatalf("request contract mismatch:\nactual:   %#v\nexpected: %#v", actual, expected)
	}
}

func TestClientExchangeCISendsRequestAndParsesResponse(t *testing.T) {
	fixture := loadCITokenContractFixture(t)
	var gotPath string
	var gotRequest CITokenRequest
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		gotPath = request.URL.Path
		if request.Method != http.MethodPost {
			t.Fatalf("method = %s", request.Method)
		}
		if request.Header.Get("Content-Type") != "application/json" {
			t.Fatalf("Content-Type = %q", request.Header.Get("Content-Type"))
		}
		if request.Header.Get(version.PackageMazeClientVersionHeader) != version.PackageMazeClientVersion() {
			t.Fatalf("client version header = %q", request.Header.Get(version.PackageMazeClientVersionHeader))
		}
		if err := json.NewDecoder(request.Body).Decode(&gotRequest); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		writer.Header().Set("Content-Type", "application/json")
		_, _ = writer.Write(fixture.Success)
	}))
	defer server.Close()

	client := NewClient(server.URL+"/v1", server.Client())
	response, err := client.ExchangeCI(context.Background(), CITokenRequest{
		Provider:          "github",
		Feed:              "your-org/npm",
		Purpose:           "install",
		Audience:          "https://api.packagemaze.com",
		OIDCToken:         "oidc-secret",
		SetupInvocationID: "setup-maze_0123456789abcdef0123456789abcdef",
		Client: map[string]any{
			"ci": map[string]any{"sha": "abcdef123456"},
		},
	})
	if err != nil {
		t.Fatalf("ExchangeCI returned error: %v", err)
	}
	if gotPath != "/v1/auth/workload-token" {
		t.Fatalf("path = %q", gotPath)
	}
	if gotRequest.OIDCToken != "oidc-secret" {
		t.Fatalf("oidc_token = %q", gotRequest.OIDCToken)
	}
	if gotRequest.Client["ci"].(map[string]any)["sha"] != "abcdef123456" {
		t.Fatalf("client = %#v", gotRequest.Client)
	}
	if gotRequest.SetupInvocationID != "setup-maze_0123456789abcdef0123456789abcdef" {
		t.Fatalf("setup_invocation_id = %q", gotRequest.SetupInvocationID)
	}
	if response.Token != "maze_ci_fixture_token" {
		t.Fatalf("token = %q", response.Token)
	}
	if response.ExpiresAt.Format(time.RFC3339) != "2026-06-08T12:30:00Z" {
		t.Fatalf("expires_at = %s", response.ExpiresAt.Format(time.RFC3339))
	}
	if strings.Join(response.Scopes, ",") != "read" {
		t.Fatalf("scopes = %#v", response.Scopes)
	}
	if response.ArtifactProtocol != "npm" {
		t.Fatalf("artifact_protocol = %q", response.ArtifactProtocol)
	}
	if response.FeedBaseURL != "https://pkg.packagemaze.com/your-org/npm" {
		t.Fatalf("feed_base_url = %q", response.FeedBaseURL)
	}
	if response.ExchangePurpose != "install" {
		t.Fatalf("exchange purpose = %q", response.ExchangePurpose)
	}
	if response.BuildNumber != 482 || response.BuildURL != "https://www.packagemaze.com/your-org/builds/482" {
		t.Fatalf("Build reference = %#v", response)
	}
}

func TestClientExchangeCIPrefersExplicitExchangePurpose(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write([]byte(`{
			"token":"maze_ci_token",
			"expires_at":"2026-06-08T12:30:00Z",
			"purpose":"cicd",
			"exchange_purpose":"publish",
			"scopes":["publish"]
		}`))
	}))
	defer server.Close()

	response, err := NewClient(server.URL, server.Client()).ExchangeCI(context.Background(), CITokenRequest{
		Provider: "manual", Feed: "your-org/npm", Purpose: "publish", Audience: "https://api.packagemaze.com", OIDCToken: "oidc-secret",
	})
	if err != nil {
		t.Fatalf("ExchangeCI returned error: %v", err)
	}
	if response.ExchangePurpose != "publish" {
		t.Fatalf("exchange purpose = %q", response.ExchangePurpose)
	}
}

func TestClientExchangeCIDoesNotExposeStoredTokenPurposeAsExchangePurpose(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write([]byte(`{
			"token":"maze_ci_token",
			"expires_at":"2026-06-08T12:30:00Z",
			"purpose":"cicd",
			"scopes":["read"]
		}`))
	}))
	defer server.Close()

	response, err := NewClient(server.URL, server.Client()).ExchangeCI(context.Background(), CITokenRequest{
		Provider: "manual", Feed: "your-org/npm", Purpose: "install", Audience: "https://api.packagemaze.com", OIDCToken: "oidc-secret",
	})
	if err != nil {
		t.Fatalf("ExchangeCI returned error: %v", err)
	}
	if response.ExchangePurpose != "install" {
		t.Fatalf("exchange purpose = %q", response.ExchangePurpose)
	}
}

func TestClientExchangeCIAcceptsBuildReference(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write([]byte(`{
			"token":"maze_ci_token",
			"expires_at":"2026-06-08T12:30:00Z",
			"purpose":"install",
			"build_number":482,
			"build_url":"https://www.packagemaze.com/your-org/builds/482"
		}`))
	}))
	defer server.Close()

	response, err := NewClient(server.URL, server.Client()).ExchangeCI(context.Background(), CITokenRequest{
		Provider: "manual", Feed: "your-org/npm", Purpose: "install", Audience: "https://api.packagemaze.com", OIDCToken: "oidc-secret",
	})
	if err != nil {
		t.Fatalf("ExchangeCI returned error: %v", err)
	}
	if response.BuildNumber != 482 || response.BuildURL != "https://www.packagemaze.com/your-org/builds/482" {
		t.Fatalf("Build reference = %#v", response)
	}
}

func TestClientExchangeCIPassesThroughIncompleteBuildReference(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write([]byte(`{
			"token":"maze_ci_token",
			"expires_at":"2026-06-08T12:30:00Z",
			"purpose":"install",
			"build_number":482
		}`))
	}))
	defer server.Close()

	response, err := NewClient(server.URL, server.Client()).ExchangeCI(context.Background(), CITokenRequest{
		Provider: "manual", Feed: "your-org/npm", Purpose: "install", Audience: "https://api.packagemaze.com", OIDCToken: "oidc-secret",
	})
	if err != nil {
		t.Fatalf("ExchangeCI returned error: %v", err)
	}
	if response.BuildNumber != 482 || response.BuildURL != "" {
		t.Fatalf("Build reference = %#v", response)
	}
}

func TestClientExchangeCIPassesThroughServerBuildURL(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write([]byte(`{
			"token":"maze_ci_token",
			"expires_at":"2026-06-08T12:30:00Z",
			"purpose":"install",
			"build_number":482,
			"build_url":"/your-org/builds/482"
		}`))
	}))
	defer server.Close()

	response, err := NewClient(server.URL, server.Client()).ExchangeCI(context.Background(), CITokenRequest{
		Provider: "manual", Feed: "your-org/npm", Purpose: "install", Audience: "https://api.packagemaze.com", OIDCToken: "oidc-secret",
	})
	if err != nil {
		t.Fatalf("ExchangeCI returned error: %v", err)
	}
	if response.BuildNumber != 482 || response.BuildURL != "/your-org/builds/482" {
		t.Fatalf("Build reference = %#v", response)
	}
}

func TestClientExchangeCIStatusErrors(t *testing.T) {
	tests := []struct {
		status int
		want   string
	}{
		{status: http.StatusBadRequest, want: "HTTP 400"},
		{status: http.StatusUnauthorized, want: "rejected this workload identity"},
		{status: http.StatusForbidden, want: "rejected this workload identity"},
		{status: http.StatusNotFound, want: "HTTP 404"},
		{status: http.StatusNotImplemented, want: "server returned HTTP 501"},
		{status: http.StatusInternalServerError, want: "server returned HTTP 500"},
	}

	for _, test := range tests {
		t.Run(http.StatusText(test.status), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
				writer.WriteHeader(test.status)
				_, _ = writer.Write([]byte(`{"detail":"No OIDC trust rule matched this workflow."}`))
			}))
			defer server.Close()

			client := NewClient(server.URL+"/v1", server.Client())
			_, err := client.ExchangeCI(context.Background(), CITokenRequest{
				Provider:  "github",
				Feed:      "your-org/npm",
				Purpose:   "install",
				Audience:  "https://api.packagemaze.com",
				OIDCToken: "oidc-secret",
			})
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("expected error containing %q, got %v", test.want, err)
			}
		})
	}
}

func TestClientExchangeCIStructuredWorkerError(t *testing.T) {
	fixture := loadCITokenContractFixture(t)
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusUnauthorized)
		_, _ = writer.Write(fixture.Rejected)
	}))
	defer server.Close()

	_, err := NewClient(server.URL, server.Client()).ExchangeCI(context.Background(), CITokenRequest{
		Provider: "oidc", Feed: "your-org/npm", Purpose: "install", Audience: "https://api.packagemaze.com", OIDCToken: "oidc-secret",
	})
	if err == nil {
		t.Fatal("expected status error")
	}
	for _, want := range []string{
		"This CI OIDC provider is not supported yet.",
		"unsupported_provider",
		"Use GitHub Actions access or a scoped static CI Token fallback for this Feed.",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("expected error containing %q, got %v", want, err)
		}
	}
}

func TestClientExchangeCIValidationErrorDoesNotPrintRawJSON(t *testing.T) {
	fixture := loadCITokenContractFixture(t)
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = writer.Write(fixture.ValidationError)
	}))
	defer server.Close()

	_, err := NewClient(server.URL, server.Client()).ExchangeCI(context.Background(), CITokenRequest{
		Provider: "manual", Feed: "your-org/npm", Purpose: "install", Audience: "https://api.packagemaze.com", OIDCToken: "oidc-secret",
	})
	if err == nil {
		t.Fatal("expected validation error")
	}
	if !strings.Contains(err.Error(), "setup_invocation_id: String should have at most 160 characters") {
		t.Fatalf("validation detail = %v", err)
	}
	if strings.Contains(err.Error(), `\"input\"`) || strings.Contains(err.Error(), "[REDACTED]") {
		t.Fatalf("raw validation payload leaked into error: %v", err)
	}
}

func TestClientExchangeCIStatusErrorRedactsOIDCToken(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusBadRequest)
		_, _ = writer.Write([]byte(`{"detail":"echoed oidc-secret in a validation error"}`))
	}))
	defer server.Close()

	client := NewClient(server.URL+"/v1", server.Client())
	_, err := client.ExchangeCI(context.Background(), CITokenRequest{
		Provider:  "github",
		Feed:      "your-org/npm",
		Purpose:   "install",
		Audience:  "https://api.packagemaze.com",
		OIDCToken: "oidc-secret",
	})
	if err == nil {
		t.Fatal("expected status error")
	}
	if strings.Contains(err.Error(), "oidc-secret") {
		t.Fatalf("OIDC token leaked into error: %v", err)
	}
	if !strings.Contains(err.Error(), "[redacted]") {
		t.Fatalf("expected redacted marker, got %v", err)
	}
}

func TestClientExchangeCIMalformedJSON(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write([]byte(`not json`))
	}))
	defer server.Close()

	client := NewClient(server.URL+"/v1", server.Client())
	_, err := client.ExchangeCI(context.Background(), CITokenRequest{
		Provider:  "github",
		Feed:      "your-org/npm",
		Purpose:   "install",
		Audience:  "https://api.packagemaze.com",
		OIDCToken: "oidc-secret",
	})
	if err == nil || !strings.Contains(err.Error(), "not valid JSON") {
		t.Fatalf("expected malformed JSON error, got %v", err)
	}
}

func TestClientExchangeCINetworkError(t *testing.T) {
	client := NewClient("https://api.packagemaze.com/v1", &http.Client{
		Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return nil, errors.New("network unavailable")
		}),
	})
	_, err := client.ExchangeCI(context.Background(), CITokenRequest{
		Provider:  "github",
		Feed:      "your-org/npm",
		Purpose:   "install",
		Audience:  "https://api.packagemaze.com",
		OIDCToken: "oidc-secret",
	})
	if !errors.Is(err, ErrUnanswered) || !strings.Contains(err.Error(), "did not answer the token exchange") {
		t.Fatalf("expected network error, got %v", err)
	}
}

func TestClientExchangeCIMarksExchangesPackageMazeMayHaveHandled(t *testing.T) {
	for name, answer := range map[string]func(http.ResponseWriter){
		"dropped connection": func(writer http.ResponseWriter) {
			connection, _, _ := http.NewResponseController(writer).Hijack()
			_ = connection.Close()
		},
		"truncated 200": func(writer http.ResponseWriter) {
			writer.Header().Set("Content-Length", "4096")
			_, _ = writer.Write([]byte(`{"token":"maze_ci_lost`))
		},
		"200 without JSON":   func(writer http.ResponseWriter) { _, _ = writer.Write([]byte("<html>")) },
		"200 without Token":  func(writer http.ResponseWriter) { _, _ = writer.Write([]byte(`{"expires_at":"2026-06-08T12:30:00Z"}`)) },
		"204 without a body": func(writer http.ResponseWriter) { writer.WriteHeader(http.StatusNoContent) },
	} {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) { answer(writer) }))
			defer server.Close()
			_, err := NewClient(server.URL, server.Client()).ExchangeCI(context.Background(), CITokenRequest{Feed: "your-org/npm", Purpose: "install"})
			if !errors.Is(err, ErrUnanswered) {
				t.Fatalf("err = %v, want it unanswered", err)
			}
		})
	}
}

func TestClientExchangeCIKeepsRefusalsCertificateFailuresAndCancellationFinal(t *testing.T) {
	refusing := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Retry-After", "7")
		writer.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer refusing.Close()
	_, err := NewClient(refusing.URL, refusing.Client()).ExchangeCI(context.Background(), CITokenRequest{Feed: "your-org/npm", Purpose: "install"})
	var status *StatusError
	if !errors.As(err, &status) || status.StatusCode != http.StatusServiceUnavailable || status.RetryAfter != "7" || errors.Is(err, ErrUnanswered) {
		t.Fatalf("err = %#v", err)
	}

	untrusted := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("reached the server") }))
	defer untrusted.Close()
	_, err = NewClient(untrusted.URL, &http.Client{}).ExchangeCI(context.Background(), CITokenRequest{Feed: "your-org/npm", Purpose: "install"})
	if err == nil || errors.Is(err, ErrUnanswered) || !strings.Contains(err.Error(), "request failed") {
		t.Fatalf("certificate failure: err = %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = NewClient(refusing.URL, refusing.Client()).ExchangeCI(ctx, CITokenRequest{Feed: "your-org/npm", Purpose: "install"})
	if !errors.Is(err, context.Canceled) || errors.Is(err, ErrUnanswered) {
		t.Fatalf("cancelled: err = %v", err)
	}
}

func TestClientExchangeCISendsTheRetrySecretAndNeverEchoesIt(t *testing.T) {
	const retrySecret = "fixture-retry-secret_0123456789abcdefABCDEF"
	var body string
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		content, _ := io.ReadAll(request.Body)
		body = string(content)
		writer.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = writer.Write([]byte(`{"detail":{"code":"extra_forbidden","message":"Unexpected retry_secret ` + retrySecret + `","recovery":"Remove ` + retrySecret + `"}}`))
	}))
	defer server.Close()
	_, err := NewClient(server.URL, server.Client()).ExchangeCI(context.Background(), CITokenRequest{
		Feed: "your-org/npm", Purpose: "install", Audience: "https://api.packagemaze.com", OIDCToken: "oidc-secret", RetrySecret: retrySecret,
	})
	if !strings.HasSuffix(body, `,"retry_secret":"`+retrySecret+`"}`) {
		t.Fatalf("body = %s", body)
	}
	if err == nil || strings.Contains(err.Error(), retrySecret) || strings.Count(err.Error(), "[redacted]") != 2 {
		t.Fatalf("err = %v", err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return fn(request)
}

func loadCITokenContractFixture(t *testing.T) ciTokenContractFixture {
	t.Helper()
	path := filepath.Join("..", "..", "testdata", "contracts", "workload-token-exchange.json")
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read CI token contract fixture: %v", err)
	}
	var fixture ciTokenContractFixture
	if err := json.Unmarshal(content, &fixture); err != nil {
		t.Fatalf("decode CI token contract fixture: %v", err)
	}
	return fixture
}

func TestClientExchangeCIReportedBody(t *testing.T) {
	packageName := "your-package"
	base := CITokenRequest{
		Provider: "oidc", Feed: "your-org/npm", Purpose: "publish", Package: &packageName,
		Audience: "https://api.packagemaze.com", OIDCToken: "oidc-fixture", SetupInvocationID: "setup-maze_fixture",
	}
	const today = `{"provider":"oidc","feed":"your-org/npm","purpose":"publish","package":"your-package","audience":"https://api.packagemaze.com","oidc_token":"oidc-fixture","setup_invocation_id":"setup-maze_fixture"}`
	tests := []struct {
		name     string
		reported *ReportedContext
		want     string
	}{
		{name: "no reported values keeps today's body", want: today},
		{name: "ref only", reported: &ReportedContext{Ref: "main"}, want: strings.TrimSuffix(today, "}") + `,"reported":{"ref":"main"}}`},
		{name: "commit only", reported: &ReportedContext{Commit: "abc123"}, want: strings.TrimSuffix(today, "}") + `,"reported":{"commit":"abc123"}}`},
		{name: "both", reported: &ReportedContext{Ref: "refs/tags/v1", Commit: "abc123"}, want: strings.TrimSuffix(today, "}") + `,"reported":{"ref":"refs/tags/v1","commit":"abc123"}}`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var body []byte
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				body, _ = io.ReadAll(request.Body)
				_, _ = writer.Write([]byte(`{"token":"maze_ci_fixture","expires_at":"2026-06-08T13:30:00Z"}`))
			}))
			defer server.Close()
			request := base
			request.Reported = test.reported
			if _, err := NewClient(server.URL+"/v1", server.Client()).ExchangeCI(context.Background(), request); err != nil {
				t.Fatalf("ExchangeCI: %v", err)
			}
			if string(body) != test.want {
				t.Fatalf("body =\n%s\nwant\n%s", body, test.want)
			}
		})
	}
}

const todaysRejectedIdentityDetail = `"category":"workload_identity_rejected","code":"workload_identity_rejected","message":"PackageMaze rejected this CI identity.","recovery":"Check the PackageMaze CI access rule and retry the CI job."`

const todaysRejectedIdentityRefusalHead = `PackageMaze rejected this workload identity.
Feed:
  your-org/npm
Provider:
  oidc
Purpose:
  install
The backend said:
  PackageMaze rejected this CI identity.
Error code:
  workload_identity_rejected
PackageMaze suggests:
  Check the PackageMaze CI access rule and retry the CI job.`

const todaysRejectedIdentityChecks = `
Check:
  - the access rule on this Feed and what it requires of the identity
  - the platform that issued the identity token, and its audience
  - the PackageMaze Feed name`

func TestClientExchangeCIRefusalWithoutAProviderSaysTheIssuerSelects(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusUnauthorized)
		_, _ = writer.Write([]byte(`{"detail":{` + todaysRejectedIdentityDetail + `}}`))
	}))
	defer server.Close()
	_, err := NewClient(server.URL+"/v1", server.Client()).ExchangeCI(context.Background(), CITokenRequest{
		Feed: "your-org/npm", Purpose: "install", Audience: "https://api.packagemaze.com", OIDCToken: "oidc-secret",
	})
	want := "Provider:\n  none named; the identity token's issuer selects it\nPurpose:"
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("err = %v, want it to contain %q", err, want)
	}
}

func TestClientExchangeCIOmitsAnEmptyProviderAndIdentityToken(t *testing.T) {
	var body []byte
	var authorization string
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, _ = io.ReadAll(request.Body)
		authorization = request.Header.Get("Authorization")
		_, _ = writer.Write([]byte(`{"token":"maze_ci_fixture","expires_at":"2026-06-08T13:30:00Z"}`))
	}))
	defer server.Close()
	client := NewClient(server.URL+"/v1", server.Client())
	tests := []struct {
		name    string
		request CITokenRequest
		want    string
	}{
		{
			name:    "supplied token, issuer selects",
			request: CITokenRequest{Feed: "your-org/npm", Purpose: "install", Audience: "https://api.packagemaze.com", OIDCToken: "oidc-fixture"},
			want:    `{"feed":"your-org/npm","purpose":"install","package":null,"audience":"https://api.packagemaze.com","oidc_token":"oidc-fixture"}`,
		},
		{
			name:    "identity token injected by the platform",
			request: CITokenRequest{Feed: "your-org/npm", Purpose: "install", Audience: "https://api.packagemaze.com"},
			want:    `{"feed":"your-org/npm","purpose":"install","package":null,"audience":"https://api.packagemaze.com"}`,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := client.ExchangeCI(context.Background(), test.request); err != nil {
				t.Fatalf("ExchangeCI: %v", err)
			}
			if string(body) != test.want {
				t.Fatalf("body =\n%s\nwant\n%s", body, test.want)
			}
			if authorization != "" {
				t.Fatalf("Authorization = %q, want none", authorization)
			}
		})
	}
}

func TestClientExchangeCIRefusalDetails(t *testing.T) {
	tests := []struct {
		name   string
		status int
		extra  string
		want   string
	}{
		{
			name:   "today's refusal is unchanged",
			status: http.StatusUnauthorized,
			want:   todaysRejectedIdentityRefusalHead + todaysRejectedIdentityChecks,
		},
		{
			name:   "details page and sign-in id replace the guessed checks",
			status: http.StatusUnauthorized,
			extra:  `,"sign_in_id":"signin_01fixture","details_url":"https://www.packagemaze.com/acme/sign-ins/signin_01fixture"`,
			want: todaysRejectedIdentityRefusalHead + "\n" +
				"Details (sign in to PackageMaze): https://www.packagemaze.com/acme/sign-ins/signin_01fixture\n" +
				"Sign-in id: signin_01fixture",
		},
		{
			name:   "details page without sign-in id",
			status: http.StatusForbidden,
			extra:  `,"details_url":"https://www.packagemaze.com/acme/sign-ins/x"`,
			want: todaysRejectedIdentityRefusalHead + "\n" +
				"Details (sign in to PackageMaze): https://www.packagemaze.com/acme/sign-ins/x",
		},
		{
			name:   "sign-in id without a details page is not shown",
			status: http.StatusUnauthorized,
			extra:  `,"sign_in_id":"signin_01fixture"`,
			want:   todaysRejectedIdentityRefusalHead + todaysRejectedIdentityChecks,
		},
		{
			name:   "http details page is ignored",
			status: http.StatusUnauthorized,
			extra:  `,"sign_in_id":"s","details_url":"http://www.packagemaze.com/acme/sign-ins/s"`,
			want:   todaysRejectedIdentityRefusalHead + todaysRejectedIdentityChecks,
		},
		{
			name:   "relative details page is ignored",
			status: http.StatusUnauthorized,
			extra:  `,"sign_in_id":"s","details_url":"/acme/sign-ins/s"`,
			want:   todaysRejectedIdentityRefusalHead + todaysRejectedIdentityChecks,
		},
		{
			name:   "non-string details page is ignored",
			status: http.StatusUnauthorized,
			extra:  `,"details_url":{"href":"https://www.packagemaze.com/"}`,
			want:   todaysRejectedIdentityRefusalHead + todaysRejectedIdentityChecks,
		},
		{
			name:   "details page with an ASCII control character is ignored",
			status: http.StatusUnauthorized,
			extra:  `,"details_url":"https://www.packagemaze.com/a\nb"`,
			want:   todaysRejectedIdentityRefusalHead + todaysRejectedIdentityChecks,
		},
		{
			name:   "control characters are escaped",
			status: http.StatusUnauthorized,
			extra:  `,"sign_in_id":"s\nFeed:\u001b[2J","details_url":"https://www.packagemaze.com/a\u009bb"`,
			want: todaysRejectedIdentityRefusalHead + "\n" +
				`Details (sign in to PackageMaze): https://www.packagemaze.com/a\u009bb` + "\n" +
				`Sign-in id: s\nFeed:\u001b[2J`,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
				writer.WriteHeader(test.status)
				_, _ = writer.Write([]byte(`{"detail":{` + todaysRejectedIdentityDetail + test.extra + `}}`))
			}))
			defer server.Close()

			_, err := NewClient(server.URL+"/v1", server.Client()).ExchangeCI(context.Background(), CITokenRequest{
				Provider: "oidc", Feed: "your-org/npm", Purpose: "install", Audience: "https://api.packagemaze.com", OIDCToken: "oidc-secret",
			})
			if err == nil {
				t.Fatal("expected status error")
			}
			if err.Error() != test.want {
				t.Fatalf("error =\n%s\nwant\n%s", err.Error(), test.want)
			}
		})
	}
}

func TestExchangeCIDoesNotFollowRedirects(t *testing.T) {
	targetCalled := false
	target := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		targetCalled = true
		writer.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(writer, `{"token":"maze_ci_redirected","expires_at":"2026-06-08T12:30:00Z"}`)
	}))
	defer target.Close()

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		http.Redirect(writer, request, target.URL, http.StatusTemporaryRedirect)
	}))
	defer server.Close()

	_, err := NewClient(server.URL+"/v1", server.Client()).ExchangeCI(context.Background(), CITokenRequest{
		Provider: "oidc", Feed: "your-org/npm", Purpose: "install", Audience: server.URL, OIDCToken: "oidc-secret-token",
	})
	if err == nil {
		t.Fatal("expected redirect refusal")
	}
	if targetCalled {
		t.Fatal("redirect target was contacted; OIDC token could have leaked")
	}
	if strings.Contains(err.Error(), "oidc-secret-token") {
		t.Fatalf("error echoed OIDC secret: %v", err)
	}
}

func TestExchangeCIRejectsUntrustedDetailsURLAndSanitizesRefusalFields(t *testing.T) {
	tests := []struct {
		name     string
		extra    string
		wantText string
		unwanted string
	}{
		{
			name:     "untrusted details_url host is ignored",
			extra:    `,"details_url":"https://evil.example/acme/sign-ins/x"`,
			wantText: todaysRejectedIdentityChecks,
			unwanted: "evil.example",
		},
		{
			name:     "details_url with userinfo is ignored",
			extra:    `,"details_url":"https://attacker@www.packagemaze.com/acme/sign-ins/x"`,
			wantText: todaysRejectedIdentityChecks,
			unwanted: "attacker@",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
				writer.WriteHeader(http.StatusUnauthorized)
				_, _ = writer.Write([]byte(`{"detail":{` + todaysRejectedIdentityDetail + test.extra + `}}`))
			}))
			defer server.Close()

			_, err := NewClient(server.URL+"/v1", server.Client()).ExchangeCI(context.Background(), CITokenRequest{
				Provider: "oidc", Feed: "your-org/npm", Purpose: "install", Audience: server.URL, OIDCToken: "oidc-secret",
			})
			if err == nil {
				t.Fatal("expected refusal")
			}
			if !strings.Contains(err.Error(), test.wantText) || strings.Contains(err.Error(), test.unwanted) {
				t.Fatalf("error = %q", err.Error())
			}
		})
	}
}

func TestExchangeCISanitizesControlCharsInStructuredErrorAndRejectsControlCharsInSuccess(t *testing.T) {
	t.Run("structured error code and detail escape terminal escapes", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
			writer.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(writer, `{"detail":{"code":"bad\u001b[31mcode","message":"denied\u001b]0;title\u0007\n::error::forged","recovery":"fix\r\nnow"}}`)
		}))
		defer server.Close()

		_, err := NewClient(server.URL+"/v1", server.Client()).ExchangeCI(context.Background(), CITokenRequest{
			Provider: "oidc", Feed: "your-org/npm", Purpose: "install", Audience: server.URL, OIDCToken: "oidc-secret",
		})
		if err == nil {
			t.Fatal("expected error")
		}
		if strings.ContainsAny(err.Error(), "\x1b\x07\r") {
			t.Fatalf("raw control characters leaked into error: %q", err.Error())
		}
		if !strings.Contains(err.Error(), `\u001b[31m`) {
			t.Fatalf("expected escaped ANSI sequence in error: %q", err.Error())
		}
	})

	t.Run("success response with control character in token or URL is rejected", func(t *testing.T) {
		cases := []struct {
			name string
			body string
		}{
			{name: "newline in token", body: `{"token":"maze_ci_ok\n::stop-commands::x","expires_at":"2026-06-08T12:30:00Z"}`},
			{name: "escape in feed_base_url", body: `{"token":"maze_ci_ok","expires_at":"2026-06-08T12:30:00Z","feed_base_url":"https://pkg.packagemaze.com/org/npm\u001b[2J"}`},
			{name: "bidi in build_url", body: `{"token":"maze_ci_ok","expires_at":"2026-06-08T12:30:00Z","build_url":"https://www.packagemaze.com/org/builds/1\u202e"}`},
			{name: "line separator in feeds", body: `{"token":"maze_ci_ok","expires_at":"2026-06-08T12:30:00Z","feeds":[{"artifact_protocol":"npm","feed":"org/npm","feed_base_url":"https://pkg.packagemaze.com/org/npm\u2028"}]}`},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
					writer.WriteHeader(http.StatusOK)
					_, _ = io.WriteString(writer, tc.body)
				}))
				defer server.Close()

				_, err := NewClient(server.URL+"/v1", server.Client()).ExchangeCI(context.Background(), CITokenRequest{
					Provider: "oidc", Feed: "your-org/npm", Purpose: "install", Audience: server.URL, OIDCToken: "oidc-secret",
				})
				if err == nil {
					t.Fatalf("expected error for %s", tc.name)
				}
			})
		}
	})
}
