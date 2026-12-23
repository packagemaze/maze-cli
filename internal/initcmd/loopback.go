package initcmd

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/packagemaze/maze-cli/internal/ci"
	"github.com/packagemaze/maze-cli/internal/endpoint"
	"github.com/packagemaze/maze-cli/internal/servertext"
)

const (
	DefaultWebURL    = "https://www.packagemaze.com"
	WebURLEnv        = "MAZE_WEB_URL"
	WebURLFlagHelp   = "PackageMaze web application base URL (default: " + WebURLEnv + ", else derived from --base-url or " + DefaultWebURL + ")"
	maxMessageRunes  = 240
	redirectWaitCap  = 15 * time.Second
	shutdownGraceCap = 2 * time.Second
)

type CallbackKind string

const (
	CallbackCreated CallbackKind = "created"
	CallbackStopped CallbackKind = "stopped"
)

// CallbackEvent is delivered once when the browser hands control back to the local loopback listener.
type CallbackEvent struct {
	Kind         CallbackKind
	Organization string
	Outcome      string
	Message      string
	// RedirectCh, when non-nil for CallbackCreated, lets the caller send the
	// Token Flow approval URL so the waiting /created request redirects in the
	// same browser tab instead of opening a second tab.
	RedirectCh chan string
}

// LoopbackServer listens on 127.0.0.1 for /created and /stopped hand-back requests.
type LoopbackServer struct {
	listener net.Listener
	server   *http.Server
	port     int
	nonce    string
	events   chan CallbackEvent
	once     sync.Once
	closed   chan struct{}
}

// ResolveWebURL picks --web-url, then MAZE_WEB_URL, then derives https://www.<domain>
// from an https://api.<domain> base URL, falling back to https://www.packagemaze.com.
func ResolveWebURL(flagValue string, baseURL string, env ci.LookupEnv) string {
	if trimmed := strings.TrimSpace(flagValue); trimmed != "" {
		return strings.TrimRight(trimmed, "/")
	}
	if env != nil {
		if value, ok := env(WebURLEnv); ok && strings.TrimSpace(value) != "" {
			return strings.TrimRight(strings.TrimSpace(value), "/")
		}
	}
	if derived := deriveWebURLFromBase(baseURL); derived != "" {
		return derived
	}
	return DefaultWebURL
}

func deriveWebURLFromBase(baseURL string) string {
	trimmed := strings.TrimSpace(baseURL)
	if trimmed == "" {
		return ""
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return ""
	}
	host := parsed.Hostname()
	if strings.HasPrefix(strings.ToLower(host), "api.") && len(host) > len("api.") {
		rest := host[len("api."):]
		newHost := "www." + rest
		if parsed.Port() != "" {
			newHost = net.JoinHostPort(newHost, parsed.Port())
		}
		return parsed.Scheme + "://" + newHost
	}
	return ""
}

// OnboardURL builds the PackageMaze /onboard URL with loopback port, nonce, and optional GitHub hints.
func OnboardURL(webURL string, port int, nonce string, remote GitRemote) (string, error) {
	parsed, err := url.Parse(strings.TrimRight(strings.TrimSpace(webURL), "/"))
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return "", errors.New("web URL must be an absolute URL")
	}
	parsed.Path = "/onboard"
	query := url.Values{}
	query.Set("cli", strconv.Itoa(port))
	query.Set("nonce", nonce)
	if remote.Owner != "" {
		query.Set("github", remote.Owner)
	}
	if remote.Repository != "" {
		query.Set("repository", remote.Repository)
	}
	parsed.RawQuery = query.Encode()
	return parsed.String(), nil
}

// StartLoopback binds 127.0.0.1:0 (or uses the injected listener) and serves /created and /stopped.
func StartLoopback(listen func() (net.Listener, error), generateNonce func() (string, error)) (*LoopbackServer, error) {
	if listen == nil {
		listen = defaultLoopbackListener
	}
	if generateNonce == nil {
		generateNonce = defaultNonce
	}
	nonce, err := generateNonce()
	if err != nil {
		return nil, fmt.Errorf("generate callback nonce: %w", err)
	}
	if len(nonce) < 16 {
		return nil, errors.New("callback nonce must be at least 16 characters")
	}
	listener, err := listen()
	if err != nil {
		return nil, fmt.Errorf("start local callback server on 127.0.0.1: %w", err)
	}
	tcpAddr, ok := listener.Addr().(*net.TCPAddr)
	if !ok || tcpAddr.Port < 1024 || tcpAddr.Port > 65535 {
		_ = listener.Close()
		return nil, errors.New("local callback server did not bind a valid TCP port")
	}

	s := &LoopbackServer{
		listener: listener,
		port:     tcpAddr.Port,
		nonce:    nonce,
		events:   make(chan CallbackEvent, 1),
		closed:   make(chan struct{}),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/created", s.handleCreated)
	mux.HandleFunc("/stopped", s.handleStopped)
	s.server = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		_ = s.server.Serve(listener)
	}()
	return s, nil
}

func (s *LoopbackServer) Port() int {
	return s.port
}

func (s *LoopbackServer) Nonce() string {
	return s.nonce
}

func (s *LoopbackServer) Events() <-chan CallbackEvent {
	return s.events
}

func (s *LoopbackServer) Close() {
	select {
	case <-s.closed:
		return
	default:
		close(s.closed)
	}
	ctx, cancel := context.WithTimeout(context.Background(), shutdownGraceCap)
	defer cancel()
	_ = s.server.Shutdown(ctx)
}

func (s *LoopbackServer) handleCreated(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writePlainResponse(w, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	if !s.validNonce(r.URL.Query().Get("nonce")) {
		writePlainResponse(w, http.StatusForbidden, "Invalid callback nonce.")
		return
	}
	orgSlug := strings.TrimSpace(r.URL.Query().Get("organization"))
	if !endpoint.ValidFeedSegment(orgSlug) {
		writePlainResponse(w, http.StatusBadRequest, "Missing or invalid organization.")
		return
	}
	redirectCh := make(chan string, 1)
	delivered := false
	s.once.Do(func() {
		s.events <- CallbackEvent{
			Kind:         CallbackCreated,
			Organization: orgSlug,
			RedirectCh:   redirectCh,
		}
		delivered = true
	})
	if !delivered {
		writeCallbackHTML(w, "Returned to maze. You can close this tab.")
		return
	}
	// Prefer an already-buffered redirect target over shutdown or timeout so a
	// fast handoff cannot race with LoopbackServer.Close().
	select {
	case target, ok := <-redirectCh:
		if writeSafeRedirect(w, r, target, ok) {
			return
		}
		writeCallbackHTML(w, "Returned to maze. You can close this tab.")
		return
	default:
	}
	timer := time.NewTimer(redirectWaitCap)
	defer timer.Stop()
	select {
	case target, ok := <-redirectCh:
		if writeSafeRedirect(w, r, target, ok) {
			return
		}
	case <-r.Context().Done():
		return
	case <-s.closed:
		select {
		case target, ok := <-redirectCh:
			if writeSafeRedirect(w, r, target, ok) {
				return
			}
		default:
		}
	case <-timer.C:
	}
	writeCallbackHTML(w, "Returned to maze. You can close this tab.")
}

func writeSafeRedirect(w http.ResponseWriter, r *http.Request, target string, ok bool) bool {
	if !ok || !isSafeRedirectURL(target) {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, target, http.StatusSeeOther)
	return true
}

func (s *LoopbackServer) handleStopped(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writePlainResponse(w, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	if !s.validNonce(r.URL.Query().Get("nonce")) {
		writePlainResponse(w, http.StatusForbidden, "Invalid callback nonce.")
		return
	}
	outcome := strings.TrimSpace(r.URL.Query().Get("outcome"))
	if outcome != "owner_needed" && outcome != "already_set_up" {
		writePlainResponse(w, http.StatusBadRequest, "Unknown stopped outcome.")
		return
	}
	message := sanitizeStoppedMessage(r.URL.Query().Get("message"))
	s.once.Do(func() {
		s.events <- CallbackEvent{
			Kind:    CallbackStopped,
			Outcome: outcome,
			Message: message,
		}
	})
	writeCallbackHTML(w, "Returned to maze. You can close this tab.")
}

func (s *LoopbackServer) validNonce(candidate string) bool {
	if len(candidate) != len(s.nonce) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(candidate), []byte(s.nonce)) == 1
}

func sanitizeStoppedMessage(raw string) string {
	cleaned := servertext.Line(raw)
	runes := []rune(cleaned)
	if len(runes) > maxMessageRunes {
		return strings.TrimSpace(string(runes[:maxMessageRunes]))
	}
	return cleaned
}

func isSafeRedirectURL(raw string) bool {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Host == "" || parsed.User != nil {
		return false
	}
	return parsed.Scheme == "https" || (parsed.Scheme == "http" && endpoint.IsLocalhost(parsed.Hostname()))
}

func writePlainResponse(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body + "\n"))
}

func writeCallbackHTML(w http.ResponseWriter, body string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintf(w, "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>PackageMaze</title></head><body><p>%s</p></body></html>", body)
}

func defaultLoopbackListener() (net.Listener, error) {
	return net.Listen("tcp", "127.0.0.1:0")
}

func defaultNonce() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}
