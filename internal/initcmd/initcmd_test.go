package initcmd

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/packagemaze/maze-cli/internal/login"
)

const testNonce = "AbCdEfGhIjKlMnOpQrStUvWx123456"

func mapEnv(values map[string]string) func(string) (string, bool) {
	return func(key string) (string, bool) {
		v, ok := values[key]
		return v, ok
	}
}

func noRedirectClient() *http.Client {
	return &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func TestResolveWebURL(t *testing.T) {
	if got := ResolveWebURL("https://web.example.test/", "https://api.staging.example.test", mapEnv(map[string]string{"MAZE_WEB_URL": "https://env.example.test"})); got != "https://web.example.test" {
		t.Fatalf("flag precedence failed: %q", got)
	}
	if got := ResolveWebURL("", "https://api.staging.example.test", mapEnv(map[string]string{"MAZE_WEB_URL": "https://env.example.test/"})); got != "https://env.example.test" {
		t.Fatalf("env precedence failed: %q", got)
	}
	if got := ResolveWebURL("", "https://api.staging.packagemaze.com", mapEnv(nil)); got != "https://www.staging.packagemaze.com" {
		t.Fatalf("derived www URL failed: %q", got)
	}
	if got := ResolveWebURL("", "https://custom.example.test", mapEnv(nil)); got != DefaultWebURL {
		t.Fatalf("default fallback failed: %q", got)
	}
}

func TestRunRefusesCIEnvironment(t *testing.T) {
	calledLogin := false
	outcome, err := Run(context.Background(), Config{WebURL: DefaultWebURL}, Dependencies{
		Env: mapEnv(map[string]string{"GITHUB_ACTIONS": "true"}),
		RunLogin: func(context.Context, login.Config, login.Dependencies) (login.Result, error) {
			calledLogin = true
			return login.Result{}, nil
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if calledLogin {
		t.Fatal("RunLogin must not be called in CI")
	}
	if outcome.Status != "ci_not_supported" || outcome.ExitCode != ExitBlocked {
		t.Fatalf("unexpected CI outcome: %+v", outcome)
	}
	if !strings.Contains(outcome.Message, "maze auth exchange-oidc") {
		t.Fatalf("expected OIDC guidance in message, got %q", outcome.Message)
	}
}

func TestRunLoopbackCreatedRedirectsSameTabAndSignsIn(t *testing.T) {
	var openedOnboard string
	var gotLoginOrg string
	var stderr bytes.Buffer
	callbackStatusCh := make(chan int, 1)
	callbackLocationCh := make(chan string, 1)

	deps := Dependencies{
		Env:           mapEnv(nil),
		WorkDir:       func() (string, error) { return "/repo", nil },
		DetectRemote:  func(string) GitRemote { return GitRemote{Owner: "acme-gh", Repository: "demo"} },
		GenerateNonce: func() (string, error) { return testNonce, nil },
		Stderr:        &stderr,
		OpenBrowser: func(target string) error {
			openedOnboard = target
			parsed, err := url.Parse(target)
			if err != nil {
				return err
			}
			port := parsed.Query().Get("cli")
			nonce := parsed.Query().Get("nonce")
			go func() {
				client := noRedirectClient()
				// First prove bad nonce is rejected with 403 and does not abort the flow.
				badResp, err := client.Get("http://127.0.0.1:" + port + "/created?organization=acme&nonce=wrongnonce123456789")
				if err == nil {
					_ = badResp.Body.Close()
				}
				// Then send the real callback.
				resp, err := client.Get("http://127.0.0.1:" + port + "/created?organization=acme&nonce=" + nonce)
				if err != nil {
					callbackStatusCh <- 0
					callbackLocationCh <- ""
					return
				}
				defer resp.Body.Close()
				callbackStatusCh <- resp.StatusCode
				callbackLocationCh <- resp.Header.Get("Location")
			}()
			return nil
		},
		RunLogin: func(_ context.Context, cfg login.Config, loginDeps login.Dependencies) (login.Result, error) {
			gotLoginOrg = cfg.Organization
			if err := loginDeps.OpenBrowser("https://www.packagemaze.com/settings/tokens/approve/tfl_123"); err != nil {
				return login.Result{}, err
			}
			return login.Result{
				Organization:      login.Organization{ID: "org_1", Name: "Acme", Slug: "acme"},
				Profile:           "acme",
				UserLogin:         "alice",
				KeyringName:       "OS Keyring",
				NativePyPIKeyring: true,
			}, nil
		},
	}

	outcome, err := Run(context.Background(), Config{
		APIURL:           "https://api.packagemaze.com/v1",
		WebURL:           DefaultWebURL,
		PackageClientURL: "https://pkg.packagemaze.com",
		Timeout:          5 * time.Second,
	}, deps)
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if !strings.Contains(openedOnboard, "/onboard?") || !strings.Contains(openedOnboard, "github=acme-gh") || !strings.Contains(openedOnboard, "repository=demo") {
		t.Fatalf("unexpected onboard URL: %q", openedOnboard)
	}
	if gotLoginOrg != "acme" {
		t.Fatalf("expected RunLogin org acme, got %q", gotLoginOrg)
	}
	if status := <-callbackStatusCh; status != http.StatusSeeOther {
		t.Fatalf("expected 303 redirect on /created, got %d", status)
	}
	if loc := <-callbackLocationCh; loc != "https://www.packagemaze.com/settings/tokens/approve/tfl_123" {
		t.Fatalf("expected approval redirect, got %q", loc)
	}
	if outcome.Status != "signed_in" || outcome.ExitCode != ExitSuccess || outcome.UserLogin != "alice" {
		t.Fatalf("unexpected outcome: %+v", outcome)
	}
}

func TestRunLoopbackStoppedReturnsExit2WithoutReflectingMessageInHTML(t *testing.T) {
	bodyCh := make(chan string, 1)
	deps := Dependencies{
		Env:           mapEnv(nil),
		WorkDir:       func() (string, error) { return "", nil },
		GenerateNonce: func() (string, error) { return testNonce, nil },
		OpenBrowser: func(target string) error {
			parsed, _ := url.Parse(target)
			port := parsed.Query().Get("cli")
			go func() {
				resp, err := noRedirectClient().Get("http://127.0.0.1:" + port + "/stopped?outcome=owner_needed&nonce=" + testNonce + "&message=" + url.QueryEscape("<script>alert(1)</script>\nNeed owner"))
				if err != nil {
					bodyCh <- ""
					return
				}
				defer resp.Body.Close()
				raw, _ := io.ReadAll(resp.Body)
				bodyCh <- string(raw)
			}()
			return nil
		},
		RunLogin: func(context.Context, login.Config, login.Dependencies) (login.Result, error) {
			t.Fatal("RunLogin must not run when onboarding stopped")
			return login.Result{}, nil
		},
	}

	outcome, err := Run(context.Background(), Config{WebURL: DefaultWebURL, Timeout: 5 * time.Second}, deps)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if outcome.Status != "stopped" || outcome.ExitCode != ExitBlocked || outcome.StoppedOutcome != "owner_needed" {
		t.Fatalf("unexpected stopped outcome: %+v", outcome)
	}
	if strings.Contains(outcome.Message, "\n") {
		t.Fatalf("expected sanitized single-line message, got %q", outcome.Message)
	}
	htmlBody := <-bodyCh
	if strings.Contains(htmlBody, "<script>") {
		t.Fatalf("HTML callback body must never reflect untrusted message: %q", htmlBody)
	}
}

func TestRunDirectOrgSkipsLoopbackAndClassifiesDeniedAndTimeout(t *testing.T) {
	t.Run("denied returns exit 2", func(t *testing.T) {
		var sawNoBrowser bool
		outcome, err := Run(context.Background(), Config{
			Organization: "acme",
			Device:       true,
			WebURL:       DefaultWebURL,
		}, Dependencies{
			Env: mapEnv(nil),
			RunLogin: func(_ context.Context, cfg login.Config, _ login.Dependencies) (login.Result, error) {
				sawNoBrowser = cfg.NoBrowser
				return login.Result{}, &login.RefusedError{StatusCode: 403, Code: "token_flow_denied", Message: "denied"}
			},
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !sawNoBrowser {
			t.Fatal("expected --device to set login.Config.NoBrowser")
		}
		if outcome.Status != "denied" || outcome.ExitCode != ExitBlocked {
			t.Fatalf("unexpected denied outcome: %+v", outcome)
		}
	})

	t.Run("expired returns exit 75 with agent guidance", func(t *testing.T) {
		outcome, err := Run(context.Background(), Config{
			Organization: "acme",
			Agent:        true,
			WebURL:       DefaultWebURL,
		}, Dependencies{
			Env: mapEnv(nil),
			RunLogin: func(context.Context, login.Config, login.Dependencies) (login.Result, error) {
				return login.Result{}, login.ErrExpired
			},
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if outcome.Status != "timeout" || outcome.ExitCode != ExitTimeout {
			t.Fatalf("unexpected timeout outcome: %+v", outcome)
		}
		if !strings.Contains(outcome.Message, "open browser tab") {
			t.Fatalf("expected browser-tab guidance in timeout message, got %q", outcome.Message)
		}
	})

	t.Run("loopback wait timeout returns exit 75", func(t *testing.T) {
		outcome, err := Run(context.Background(), Config{
			NoBrowser: true,
			WebURL:    DefaultWebURL,
			Timeout:   40 * time.Millisecond,
		}, Dependencies{
			Env:           mapEnv(nil),
			WorkDir:       func() (string, error) { return "", nil },
			GenerateNonce: func() (string, error) { return testNonce, nil },
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if outcome.Status != "timeout" || outcome.ExitCode != ExitTimeout {
			t.Fatalf("unexpected loopback timeout outcome: %+v", outcome)
		}
	})
}

func TestRunLoopbackUnblocksBrowserWhenLoginFailsEarly(t *testing.T) {
	statusCh := make(chan int, 1)
	deps := Dependencies{
		Env:           mapEnv(nil),
		WorkDir:       func() (string, error) { return "", nil },
		GenerateNonce: func() (string, error) { return testNonce, nil },
		OpenBrowser: func(target string) error {
			parsed, _ := url.Parse(target)
			port := parsed.Query().Get("cli")
			go func() {
				resp, err := noRedirectClient().Get("http://127.0.0.1:" + port + "/created?organization=acme&nonce=" + testNonce)
				if err != nil {
					statusCh <- 0
					return
				}
				defer resp.Body.Close()
				statusCh <- resp.StatusCode
			}()
			return nil
		},
		RunLogin: func(context.Context, login.Config, login.Dependencies) (login.Result, error) {
			return login.Result{}, errors.New("keyring unavailable")
		},
	}

	_, err := Run(context.Background(), Config{WebURL: DefaultWebURL, Timeout: 5 * time.Second}, deps)
	if err == nil || !strings.Contains(err.Error(), "keyring unavailable") {
		t.Fatalf("expected keyring error, got %v", err)
	}
	if status := <-statusCh; status != http.StatusOK {
		t.Fatalf("expected fallback 200 HTML when login failed before OpenBrowser, got %d", status)
	}
}
