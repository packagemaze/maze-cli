package login

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/packagemaze/maze-cli/internal/httpretry"
	"github.com/packagemaze/maze-cli/internal/servertext"
	"github.com/packagemaze/maze-cli/internal/version"
)

const (
	maxResponseBytes   = 1024 * 1024
	defaultHTTPTimeout = 30 * time.Second
)

// errUnanswered is a request PackageMaze may or may not have handled: the connection failed,
// or a 2xx answer could not be read.
var errUnanswered = errors.New("PackageMaze did not answer")

// StartRequest is what maze asks PackageMaze for; a person narrows it in the browser.
type StartRequest struct {
	Organization string `json:"organization"`
	Access       string `json:"access"`
	Feeds        any    `json:"feeds"`
	TokenName    string `json:"token_name"`
}

// Started names the flow. CollectSecret proves this process started it and never leaves it.
type Started struct {
	FlowID          string `json:"flow_id"`
	CollectSecret   string `json:"collect_secret"`
	ApprovalURL     string `json:"approval_url"`
	ExpiresAt       string `json:"expires_at"`
	IntervalSeconds int    `json:"interval_seconds"`
}

type Organization struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Slug string `json:"slug"`
}

type Feed struct {
	ID               string `json:"id"`
	Name             string `json:"name"`
	ArtifactProtocol string `json:"artifact_protocol,omitempty"`
	FeedBaseURL      string `json:"feed_base_url,omitempty"`
}

// Collected carries the Token Secret. It is stored in the OS keyring and nowhere else.
type Collected struct {
	TokenSecret  string       `json:"token_secret"`
	TokenID      string       `json:"token_id"`
	TokenName    string       `json:"token_name"`
	UserLogin    string       `json:"user_login,omitempty"`
	Access       string       `json:"access"`
	Feeds        []Feed       `json:"feeds"`
	ExpiresAt    string       `json:"expires_at"`
	Organization Organization `json:"organization"`
}

// RefusedError is any PackageMaze answer of HTTP 300 or above. Code, Message and Recovery come
// from the body when it has them; RetryAfter is the Retry-After header, or 0 when absent.
type RefusedError struct {
	StatusCode int
	Code       string
	Message    string
	Recovery   string
	RetryAfter time.Duration
}

func (e *RefusedError) Error() string {
	message := strings.TrimSpace(e.Message)
	if message == "" {
		message = fmt.Sprintf("PackageMaze answered HTTP %d", e.StatusCode)
	}
	if e.Recovery != "" {
		return message + " " + e.Recovery
	}
	return message
}

// Revoked records a confirmed server-side self-revocation of a PackageMaze Token.
type Revoked struct {
	Status    string `json:"status"`
	TokenID   string `json:"token_id,omitempty"`
	RevokedAt string `json:"revoked_at,omitempty"`
}

// Client speaks the auth endpoints under the PackageMaze API root.
type Client struct {
	APIURL     string
	HTTPClient *http.Client
}

func (c Client) Start(ctx context.Context, request StartRequest) (Started, error) {
	var started Started
	status, err := c.post(ctx, "/auth/token-flows", request, &started)
	if err != nil {
		return Started{}, err
	}
	if _, err := time.Parse(time.RFC3339, started.ExpiresAt); err != nil || status != http.StatusCreated || started.FlowID == "" || started.CollectSecret == "" || started.ApprovalURL == "" {
		return Started{}, errors.New("PackageMaze did not start a Token request")
	}
	return started, nil
}

// Collect answers the Token once approved, or (nil, nil) while the person has not decided.
func (c Client) Collect(ctx context.Context, started Started) (*Collected, error) {
	var collected Collected
	status, err := c.post(ctx, "/auth/token-flows/"+started.FlowID+"/collect", map[string]string{"collect_secret": started.CollectSecret}, &collected, started.CollectSecret)
	if err != nil {
		return nil, err
	}
	if status == http.StatusAccepted {
		return nil, nil
	}
	if collected.TokenSecret == "" {
		return nil, fmt.Errorf("%w: the answer carried no Token", errUnanswered)
	}
	return &collected, nil
}

// Revoke revokes the presented bearer Token on PackageMaze using the Token
// itself. Redirects are refused so the Token Secret cannot leave the configured
// API host, and the Token Secret is redacted from every error string.
func (c Client) Revoke(ctx context.Context, token string) (Revoked, error) {
	secret := strings.TrimSpace(token)
	if secret == "" {
		return Revoked{}, errors.New("Token Secret must not be empty")
	}
	if strings.ContainsAny(secret, "\r\n\x00") {
		return Revoked{}, errors.New("Token Secret contains unsupported control characters")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.APIURL, "/")+"/auth/token/revoke", nil)
	if err != nil {
		return Revoked{}, fmt.Errorf("build Token revoke request: %s", servertext.Line(err.Error(), secret))
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Authorization", "Bearer "+secret)
	request.Header.Set(version.PackageMazeClientVersionHeader, version.PackageMazeClientVersion())

	httpClient := c.httpClient()
	response, err := httpClient.Do(request)
	if err != nil {
		return Revoked{}, requestFailed(ctx, err, secret)
	}
	defer response.Body.Close()

	content, readErr := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes))
	if response.StatusCode >= 300 {
		return Revoked{}, refused(response, content, secret)
	}
	if response.StatusCode == http.StatusNoContent {
		return Revoked{Status: "revoked"}, nil
	}
	if readErr != nil {
		return Revoked{}, fmt.Errorf("%w: read HTTP %d answer: %s", errUnanswered, response.StatusCode, servertext.Line(readErr.Error(), secret))
	}
	var revoked Revoked
	if err := json.Unmarshal(content, &revoked); err != nil {
		return Revoked{}, fmt.Errorf("%w: HTTP %d answer was not valid JSON: %s", errUnanswered, response.StatusCode, servertext.Line(err.Error(), secret))
	}
	if revoked.Status != "revoked" {
		return Revoked{}, fmt.Errorf("%w: PackageMaze did not confirm Token revocation", errUnanswered)
	}
	return revoked, nil
}

func (c Client) httpClient() *http.Client {
	baseClient := c.HTTPClient
	if baseClient == nil {
		baseClient = &http.Client{Timeout: defaultHTTPTimeout}
	}
	httpClient := *baseClient
	if httpClient.Timeout <= 0 {
		httpClient.Timeout = defaultHTTPTimeout
	}
	// Never follow redirects: a redirect could replay collect_secret or token_secret
	// to another host or over cleartext HTTP.
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &httpClient
}

// post sends body and decodes a 2xx answer into out. secrets are values in body
// that must never appear in a refusal's text.
func (c Client) post(ctx context.Context, child string, body any, out any, secrets ...string) (int, error) {
	encoded, err := json.Marshal(body)
	if err != nil {
		return 0, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.APIURL, "/")+child, bytes.NewReader(encoded))
	if err != nil {
		return 0, err
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set(version.PackageMazeClientVersionHeader, version.PackageMazeClientVersion())
	httpClient := c.httpClient()
	response, err := httpClient.Do(request)
	if err != nil {
		return 0, requestFailed(ctx, err, secrets...)
	}
	defer response.Body.Close()
	content, readErr := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes))
	if response.StatusCode >= 300 {
		return 0, refused(response, content, secrets...)
	}
	if readErr != nil {
		return 0, fmt.Errorf("%w: read HTTP %d answer: %s", errUnanswered, response.StatusCode, servertext.Line(readErr.Error(), secrets...))
	}
	if err := json.Unmarshal(content, out); err != nil {
		return 0, fmt.Errorf("%w: HTTP %d answer was not valid JSON: %s", errUnanswered, response.StatusCode, servertext.Line(err.Error(), secrets...))
	}
	return response.StatusCode, nil
}

// requestFailed keeps a certificate failure final: it will not fix itself and may mean interception.
func requestFailed(ctx context.Context, err error, secrets ...string) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	cleaned := servertext.Line(err.Error(), secrets...)
	if httpretry.CertificateFailure(err) {
		return fmt.Errorf("PackageMaze request failed: %s", cleaned)
	}
	return fmt.Errorf("%w: %s", errUnanswered, cleaned)
}

func refused(response *http.Response, content []byte, secrets ...string) error {
	var payload struct {
		Code   string          `json:"code"`
		Detail json.RawMessage `json:"detail"`
	}
	_ = json.Unmarshal(content, &payload)
	var detail struct {
		Code     string `json:"code"`
		Message  string `json:"message"`
		Recovery string `json:"recovery"`
	}
	_ = json.Unmarshal(payload.Detail, &detail)
	detail.Code = servertext.Line(detail.Code, secrets...)
	detail.Message = servertext.Line(detail.Message, secrets...)
	detail.Recovery = servertext.Line(detail.Recovery, secrets...)
	var sentence string
	if payload.Code == "credential_paused" && json.Unmarshal(payload.Detail, &sentence) == nil {
		// A paused Token is the one refusal whose detail is PackageMaze's own
		// sentence; every other answer is read as before.
		if message := servertext.Line(sentence, secrets...); message != "" {
			detail.Code, detail.Message = payload.Code, message
		}
	}
	retryAfter, _ := httpretry.RetryAfter(response.Header.Get("Retry-After"), time.Now())
	return &RefusedError{StatusCode: response.StatusCode, Code: detail.Code, Message: detail.Message, Recovery: detail.Recovery, RetryAfter: max(retryAfter, 0)}
}
