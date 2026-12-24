package doctor

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/packagemaze/maze-cli/internal/tokensource"
)

func TestHTTPProberSpeaksLikeEachPackageClient(t *testing.T) {
	var seen []*http.Request
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		seen = append(seen, request.Clone(context.Background()))
		switch request.URL.Path {
		case "/acme/npm/-/whoami":
			if request.Header.Get("Authorization") != "Bearer pm_good" {
				writer.Header().Set("WWW-Authenticate", `Bearer realm="PackageMaze", error="invalid_token"`)
				writer.WriteHeader(http.StatusUnauthorized)
				_, _ = writer.Write([]byte(`{"detail":"PackageMaze Token was rejected."}`))
				return
			}
			_, _ = writer.Write([]byte(`{"username":"kko"}`))
		case "/acme/pypi/simple/":
			expected := "Basic " + base64.StdEncoding.EncodeToString([]byte("__token__:pm_good"))
			if request.Header.Get("Authorization") != expected {
				writer.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = writer.Write([]byte("<html><body><a href=\"demo/\">demo</a></body></html>"))
		case "/acme/missing/-/whoami":
			writer.WriteHeader(http.StatusNotFound)
		default:
			writer.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer server.Close()
	domain, err := newPackageClientDomain(server.URL, true)
	if err != nil {
		t.Fatal(err)
	}
	prober := NewHTTPProber(server.Client(), true)

	npm := prober.Probe(context.Background(), ProbeRequest{Feed: domain.feed("acme", "npm"), Protocol: ProtocolNpm, Token: "pm_good"})
	if npm.Outcome != ProbeAccepted || npm.Username != "kko" || npm.StatusCode != 200 {
		t.Fatalf("npm probe = %#v", npm)
	}
	rejected := prober.Probe(context.Background(), ProbeRequest{Feed: domain.feed("acme", "npm"), Protocol: ProtocolNpm, Token: "pm_bad"})
	if rejected.Outcome != ProbeTokenRejected || rejected.StatusCode != 401 {
		t.Fatalf("rejected probe = %#v", rejected)
	}
	pypi := prober.Probe(context.Background(), ProbeRequest{Feed: domain.feed("acme", "pypi"), Protocol: ProtocolPyPI, Token: "pm_good"})
	if pypi.Outcome != ProbeAccepted {
		t.Fatalf("pypi probe = %#v", pypi)
	}
	missing := prober.Probe(context.Background(), ProbeRequest{Feed: domain.feed("acme", "missing"), Protocol: ProtocolNpm, Token: "pm_good"})
	if missing.Outcome != ProbeFeedNotFound {
		t.Fatalf("missing probe = %#v", missing)
	}
	unavailable := prober.Probe(context.Background(), ProbeRequest{Feed: domain.feed("acme", "broken"), Protocol: ProtocolNpm, Token: "pm_good"})
	if unavailable.Outcome != ProbeUnavailable || unavailable.StatusCode != 500 {
		t.Fatalf("unavailable probe = %#v", unavailable)
	}
	paths := make([]string, 0, len(seen))
	for _, request := range seen {
		paths = append(paths, request.URL.Path)
		if request.Method != http.MethodGet {
			t.Fatalf("non-GET request %s %s", request.Method, request.URL)
		}
		if !strings.HasPrefix(request.Header.Get("X-PackageMaze-Client-Version"), "maze/") {
			t.Fatalf("client version header missing on %s", request.URL)
		}
	}
	if strings.Join(paths, " ") != "/acme/npm/-/whoami /acme/npm/-/whoami /acme/pypi/simple/ /acme/missing/-/whoami /acme/broken/-/whoami" {
		t.Fatalf("requests = %v", paths)
	}
}

func TestHTTPProberNeverFollowsRedirects(t *testing.T) {
	var elsewhereHits atomic.Int32
	elsewhere := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		elsewhereHits.Add(1)
		writer.WriteHeader(http.StatusOK)
	}))
	defer elsewhere.Close()
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		http.Redirect(writer, request, elsewhere.URL+"/acme/npm/-/whoami", http.StatusFound)
	}))
	defer server.Close()
	domain, err := newPackageClientDomain(server.URL, true)
	if err != nil {
		t.Fatal(err)
	}
	result := NewHTTPProber(server.Client(), true).Probe(context.Background(), ProbeRequest{Feed: domain.feed("acme", "npm"), Protocol: ProtocolNpm, Token: "pm_secret"})
	if result.Outcome != ProbeUnexpected || result.StatusCode != http.StatusFound {
		t.Fatalf("redirect result = %#v", result)
	}
	if elsewhereHits.Load() != 0 {
		t.Fatalf("the redirect target was contacted %d times", elsewhereHits.Load())
	}
}

func TestHTTPProberRefusesPlainHTTPOutsideLocalhostAndRedactsErrors(t *testing.T) {
	prober := NewHTTPProber(&http.Client{Transport: failingTransport{}}, false)
	result := prober.Probe(context.Background(), ProbeRequest{Feed: Feed{Organization: "acme", Name: "npm", BaseURL: "http://pkg.example.test/acme/npm/"}, Protocol: ProtocolNpm, Token: "pm_x"})
	if result.Outcome != ProbeUnexpected || result.Err == nil {
		t.Fatalf("result = %#v", result)
	}
	unreachable := prober.Probe(context.Background(), ProbeRequest{Feed: Feed{Organization: "acme", Name: "npm", BaseURL: "https://pkg.example.test/acme/npm/"}, Protocol: ProtocolNpm, Token: "pm_secret"})
	if unreachable.Outcome != ProbeUnreachable || strings.Contains(unreachable.Err.Error(), "pm_secret") {
		t.Fatalf("unreachable = %#v", unreachable)
	}
}

type failingTransport struct{}

func (failingTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return nil, errors.New("dial failed for " + request.Header.Get("Authorization"))
}

const pausedSentence = "This Token is paused until its owner signs in to acme with single sign-on. If that's you, sign in at https://app.example.com/acme, then try again."

func pausedBody(detail string) string {
	encoded, _ := json.Marshal(map[string]string{"code": "credential_paused", "detail": detail, "error": detail})
	return string(encoded)
}

func TestHTTPProberReportsAPausedTokenInPackageMazesWords(t *testing.T) {
	const token = "pm_paused_secret"
	rejectedMessage := "PackageMaze refused MAZE_TOKEN for Feed acme/npm (HTTP %d from %s). Either the Token cannot read that Feed (it may be revoked, expired, created for another Feed, or without Read access) or no such Feed exists; the answer does not say which."
	cases := []struct {
		name    string
		status  int
		body    string
		outcome ProbeOutcome
		reason  string
	}{
		{"403 paused", 403, pausedBody(pausedSentence), ProbeTokenPaused, pausedSentence},
		{"401 paused", 401, pausedBody(pausedSentence), ProbeTokenPaused, pausedSentence},
		{"403 other JSON", 403, `{"code":"credential_revoked","detail":"This Token was revoked."}`, ProbeTokenRejected, ""},
		{"403 detail only", 403, `{"detail":"PackageMaze Token was rejected."}`, ProbeTokenRejected, ""},
		{"403 not JSON", 403, `<html>Forbidden</html>`, ProbeTokenRejected, ""},
		{"403 no body", 403, ``, ProbeTokenRejected, ""},
		{"403 detail object", 403, `{"code":"credential_paused","detail":{"message":"paused"}}`, ProbeTokenRejected, ""},
		{"403 detail empty", 403, `{"code":"credential_paused","detail":""}`, ProbeTokenRejected, ""},
		{"403 detail blank", 403, `{"code":"credential_paused","detail":"  \n "}`, ProbeTokenRejected, ""},
		{"403 detail null", 403, `{"code":"credential_paused","detail":null}`, ProbeTokenRejected, ""},
		{"403 detail missing", 403, `{"code":"credential_paused","error":"paused"}`, ProbeTokenRejected, ""},
		{"403 code not a string", 403, `{"code":7,"detail":"paused"}`, ProbeTokenRejected, ""},
		{"404 paused body", 404, pausedBody(pausedSentence), ProbeFeedNotFound, ""},
		{"403 paused names the Token", 403, pausedBody("Token " + token + " and pm_other_secret are paused."), ProbeTokenPaused, "Token [redacted] and [redacted] are paused."},
		{"403 paused with newline and escape", 403, pausedBody("Paused.\nmaze doctor: pass\x1b[2J\u202eevil\r"), ProbeTokenPaused, `Paused.\nmaze doctor: pass\u001b[2J\u202eevil`},
		{"403 paused sentence too long", 403, pausedBody(strings.Repeat("a", 2000)), ProbeTokenPaused, strings.Repeat("a", 399) + "…"},
		{"403 paused body beyond the read limit", 403, pausedBody(strings.Repeat("a", 70*1024)), ProbeTokenRejected, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
				writer.Header().Set("Cache-Control", "no-store")
				writer.Header().Set("Content-Type", "application/json")
				writer.WriteHeader(tc.status)
				_, _ = writer.Write([]byte(tc.body))
			}))
			defer server.Close()
			domain, err := newPackageClientDomain(server.URL, true)
			if err != nil {
				t.Fatal(err)
			}
			feed := domain.feed("acme", "npm")
			result := NewHTTPProber(server.Client(), true).Probe(context.Background(), ProbeRequest{Feed: feed, Protocol: ProtocolNpm, Token: token})
			if result.Outcome != tc.outcome || result.Reason != tc.reason || result.StatusCode != tc.status {
				t.Fatalf("result = %#v, want outcome %s reason %q", result, tc.outcome, tc.reason)
			}
			source := tokensource.Source{Origin: tokensource.Origin{Kind: tokensource.KindEnv, Name: "MAZE_TOKEN"}, Token: token}
			got := probeCheck(result, feed, ProtocolNpm, source)
			target := probeURL(feed, ProtocolNpm)
			switch tc.outcome {
			case ProbeTokenPaused:
				want := fmt.Sprintf("PackageMaze paused MAZE_TOKEN, so it cannot read Feed acme/npm (HTTP %d from %s).", tc.status, target)
				if got.Code != "read_token_paused" || got.Status != StatusFail || got.Summary != want || got.Remediation != tc.reason {
					t.Fatalf("check = %#v", got)
				}
			case ProbeTokenRejected:
				if got.Code != "read_token_rejected" || got.Summary != fmt.Sprintf(rejectedMessage, tc.status, target) || got.Remediation != "Check the Organization and Feed names first. If they are right: "+rejectedFix(source, feed) {
					t.Fatalf("check = %#v", got)
				}
			}
			var rendered bytes.Buffer
			report := Report{Checks: []Check{got}}
			for _, format := range []Format{FormatMarkdown, FormatJSON} {
				if err := Write(report, format, &rendered, token); err != nil {
					t.Fatal(err)
				}
			}
			if strings.Contains(rendered.String(), token) || strings.Contains(rendered.String(), "pm_other_secret") || strings.ContainsAny(rendered.String(), "\x1b\r\u202e") {
				t.Fatalf("unsafe report:\n%s", rendered.String())
			}
		})
	}
}

func TestHTTPProberRedactsTheTokenItSentFromAPausedSentence(t *testing.T) {
	const token = "plain-token-value-1234"
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusForbidden)
		_, _ = writer.Write([]byte(pausedBody("Token " + token + " is paused.")))
	}))
	defer server.Close()
	domain, err := newPackageClientDomain(server.URL, true)
	if err != nil {
		t.Fatal(err)
	}
	result := NewHTTPProber(server.Client(), true).Probe(context.Background(), ProbeRequest{Feed: domain.feed("acme", "npm"), Protocol: ProtocolNpm, Token: token})
	if result.Outcome != ProbeTokenPaused || result.Reason != "Token [redacted] is paused." {
		t.Fatalf("result = %#v", result)
	}
}

func TestHTTPProberSanitizesUsernameAndRedactsBase64BasicCredentials(t *testing.T) {
	const token = "plain-pypi-secret-9876"
	basic := base64.StdEncoding.EncodeToString([]byte("__token__:" + token))

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/acme/npm/-/whoami":
			_, _ = writer.Write([]byte(`{"username":"kko\u001b[31m\n## Fake\u202e"}`))
		case "/acme/pypi/simple/":
			writer.WriteHeader(http.StatusForbidden)
			_, _ = writer.Write([]byte(pausedBody("Echoed Basic " + basic + " header.")))
		}
	}))
	defer server.Close()
	domain, err := newPackageClientDomain(server.URL, true)
	if err != nil {
		t.Fatal(err)
	}
	prober := NewHTTPProber(server.Client(), true)

	npm := prober.Probe(context.Background(), ProbeRequest{Feed: domain.feed("acme", "npm"), Protocol: ProtocolNpm, Token: token})
	if npm.Outcome != ProbeAccepted || strings.ContainsAny(npm.Username, "\x1b\n\u202e") {
		t.Fatalf("unsanitized username: %#v", npm)
	}

	pypi := prober.Probe(context.Background(), ProbeRequest{Feed: domain.feed("acme", "pypi"), Protocol: ProtocolPyPI, Token: token})
	if pypi.Outcome != ProbeTokenPaused || strings.Contains(pypi.Reason, basic) || !strings.Contains(pypi.Reason, "[redacted]") {
		t.Fatalf("base64 Basic credential leaked in paused reason: %#v", pypi)
	}

	unreachable := NewHTTPProber(&http.Client{Transport: failingTransport{}}, false).Probe(context.Background(), ProbeRequest{
		Feed:     Feed{Organization: "acme", Name: "pypi", BaseURL: "https://pkg.example.test/acme/pypi/"},
		Protocol: ProtocolPyPI,
		Token:    token,
	})
	if unreachable.Outcome != ProbeUnreachable || strings.Contains(unreachable.Err.Error(), basic) {
		t.Fatalf("base64 Basic credential leaked in transport error: %#v", unreachable)
	}
}
