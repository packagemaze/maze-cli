package doctor

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/packagemaze/maze-cli/internal/endpoint"
	"github.com/packagemaze/maze-cli/internal/servertext"
	"github.com/packagemaze/maze-cli/internal/tokensource"
	"github.com/packagemaze/maze-cli/internal/version"
)

type ProbeOutcome string

const (
	ProbeAccepted      ProbeOutcome = "accepted"
	ProbeTokenRejected ProbeOutcome = "token_rejected"
	ProbeTokenPaused   ProbeOutcome = "token_paused"
	ProbeFeedNotFound  ProbeOutcome = "feed_not_found"
	ProbeThrottled     ProbeOutcome = "throttled"
	ProbeUnavailable   ProbeOutcome = "unavailable"
	ProbeUnreachable   ProbeOutcome = "unreachable"
	ProbeUnexpected    ProbeOutcome = "unexpected"
)

type ProbeRequest struct {
	Feed     Feed
	Protocol ArtifactProtocol
	Token    string
}

type ProbeResult struct {
	Outcome    ProbeOutcome
	StatusCode int
	Username   string
	// Reason is PackageMaze's own sentence for a paused Token, redacted and
	// made safe to print on one line; empty for every other outcome.
	Reason string
	// Fingerprint is the SHA256: fingerprint of a Hex Feed's public key.
	Fingerprint string
	Err         error
}

// Prober makes the one read-only request a package client would make with the
// Token, against the Feed the repository is configured for, and nothing else.
type Prober interface {
	Probe(context.Context, ProbeRequest) ProbeResult
}

type HTTPProber struct {
	allowInsecureLocalhost bool
	httpClient             *http.Client
}

// NewHTTPProber copies the client so that redirects are never followed: a
// redirect could carry the Token to another host or to plain http, and a 3xx
// answer is reported as the unexpected response it is.
func NewHTTPProber(httpClient *http.Client, allowInsecureLocalhost bool) *HTTPProber {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 15 * time.Second}
	}
	client := *httpClient
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &HTTPProber{allowInsecureLocalhost: allowInsecureLocalhost, httpClient: &client}
}

// probeURL is the npm whoami control, the PyPI Simple API root, the Hex
// repository's public key, the NuGet service index, or the Feed Base URL that is
// the root of a Maven repository. None changes anything, and each needs a Token with Read access to the Feed, except the service
// index, which also answers a Token that can only publish.
func probeURL(feed Feed, protocol ArtifactProtocol) string {
	switch protocol {
	case ProtocolPyPI:
		return feed.SimpleURL()
	case ProtocolHex:
		return feed.HexPublicKeyURL()
	case ProtocolNuGet:
		return feed.NuGetServiceIndexURL()
	case ProtocolMaven:
		return feed.BaseURL
	}
	return feed.BaseURL + "-/whoami"
}

func (p *HTTPProber) Probe(ctx context.Context, request ProbeRequest) ProbeResult {
	target := probeURL(request.Feed, request.Protocol)
	if err := endpoint.ValidateURL("package-client-url", target, p.allowInsecureLocalhost); err != nil {
		return ProbeResult{Outcome: ProbeUnexpected, Err: err}
	}
	httpRequest, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return ProbeResult{Outcome: ProbeUnexpected, Err: err}
	}
	probeSecrets := []string{request.Token}
	if request.Protocol == ProtocolPyPI || request.Protocol == ProtocolNuGet || request.Protocol == ProtocolMaven {
		accept := "application/vnd.pypi.simple.v1+html, text/html;q=0.9"
		switch request.Protocol {
		case ProtocolNuGet:
			accept = "application/json"
		case ProtocolMaven:
			accept = "*/*"
		}
		httpRequest.Header.Set("Accept", accept)
		credentials := base64.StdEncoding.EncodeToString([]byte("__token__:" + request.Token))
		httpRequest.Header.Set("Authorization", "Basic "+credentials)
		if request.Token != "" {
			probeSecrets = append(probeSecrets, credentials)
			if rawCreds := base64.RawStdEncoding.EncodeToString([]byte("__token__:" + request.Token)); rawCreds != credentials {
				probeSecrets = append(probeSecrets, rawCreds)
			}
		}
	} else if request.Protocol == ProtocolHex {
		// Hex sends the key as the whole header value, with no scheme.
		httpRequest.Header.Set("Authorization", request.Token)
	} else {
		httpRequest.Header.Set("Accept", "application/json")
		httpRequest.Header.Set("Authorization", "Bearer "+request.Token)
	}
	httpRequest.Header.Set("User-Agent", version.PackageMazeClientVersion()+" doctor")
	httpRequest.Header.Set(version.PackageMazeClientVersionHeader, version.PackageMazeClientVersion())

	response, err := p.httpClient.Do(httpRequest)
	if err != nil {
		return ProbeResult{Outcome: ProbeUnreachable, Err: errors.New(servertext.Line(err.Error(), probeSecrets...))}
	}
	defer response.Body.Close()
	result := ProbeResult{StatusCode: response.StatusCode}
	body := io.LimitReader(response.Body, 64*1024)
	switch {
	case response.StatusCode == http.StatusOK && request.Protocol == ProtocolHex:
		key, err := readHexPublicKey(response.Body)
		if err != nil {
			result.Outcome = ProbeUnexpected
			result.Err = fmt.Errorf("HTTP 200, but %w", err)
			break
		}
		result.Outcome = ProbeAccepted
		result.Fingerprint = hexFingerprint(key)
	case response.StatusCode == http.StatusOK:
		result.Outcome = ProbeAccepted
		if request.Protocol == ProtocolNpm {
			var payload struct {
				Username string `json:"username"`
			}
			if json.NewDecoder(body).Decode(&payload) == nil {
				result.Username = servertext.Line(payload.Username, probeSecrets...)
			}
		}
	case response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden:
		result.Outcome = ProbeTokenRejected
		if reason := pausedReason(body, probeSecrets...); reason != "" {
			result.Outcome = ProbeTokenPaused
			result.Reason = reason
		}
	case response.StatusCode == http.StatusNotFound && request.Protocol == ProtocolHex:
		// A Hex Feed does not reveal whether it exists, so neither does the report.
		result.Outcome = ProbeTokenRejected
	case response.StatusCode == http.StatusNotFound:
		result.Outcome = ProbeFeedNotFound
	case response.StatusCode == http.StatusTooManyRequests:
		result.Outcome = ProbeThrottled
	case response.StatusCode >= http.StatusInternalServerError:
		result.Outcome = ProbeUnavailable
	default:
		result.Outcome = ProbeUnexpected
	}
	_, _ = io.Copy(io.Discard, body)
	return result
}

// pausedReason is PackageMaze's sentence when a refusal says the Token is
// paused: a JSON body whose code is credential_paused and whose detail is a
// non-empty string. Any other body, including one cut short by the read limit,
// yields "".
func pausedReason(body io.Reader, secrets ...string) string {
	var payload struct {
		Code   string          `json:"code"`
		Detail json.RawMessage `json:"detail"`
	}
	if json.NewDecoder(body).Decode(&payload) != nil || payload.Code != "credential_paused" {
		return ""
	}
	var detail string
	if json.Unmarshal(payload.Detail, &detail) != nil {
		return ""
	}
	return servertext.Line(detail, secrets...)
}

// probeCheck turns one probe into the check a person or agent acts on. A
// refusal is reported as exactly that: it does not say whether the Token is
// revoked, expired, or for another Feed, or whether the Feed exists at all.
// A paused Token is the one refusal PackageMaze explains, in its own words.
func probeCheck(result ProbeResult, feed Feed, protocol ArtifactProtocol, source tokensource.Source) Check {
	target := probeURL(feed, protocol)
	switch result.Outcome {
	case ProbeAccepted:
		as := ""
		if result.Username != "" {
			as = fmt.Sprintf(" as %s", result.Username)
		}
		remediation := "No action needed."
		summary := fmt.Sprintf("PackageMaze accepts %s for reads from Feed %s%s (%s answered HTTP 200).", source.Label(), feed.Slug(), as, target)
		if result.Fingerprint != "" {
			summary += fmt.Sprintf(" The Feed's public key has fingerprint %s.", result.Fingerprint)
			remediation = "No action needed. Before you pass the fingerprint to --fetch-public-key, compare it with the one PackageMaze shows for the Feed."
		}
		if protocol == ProtocolNuGet {
			summary = fmt.Sprintf("PackageMaze accepts %s for Feed %s (%s answered HTTP 200).", source.Label(), feed.Slug(), target)
			remediation = "No action needed. That address also accepts a Token that can only publish, so if a restore is refused, check that the Token has Read access."
		}
		return check("read_token_ready", StatusPass, summary, remediation).forFeed(feed)
	case ProbeTokenRejected:
		return check(
			"read_token_rejected",
			StatusFail,
			fmt.Sprintf("PackageMaze refused %s for Feed %s (HTTP %d from %s). Either the Token cannot read that Feed (it may be revoked, expired, created for another Feed, or without Read access) or no such Feed exists; the answer does not say which.", source.Label(), feed.Slug(), result.StatusCode, target),
			"Check the Organization and Feed names first. If they are right: "+rejectedFix(source, feed),
		).forFeed(feed)
	case ProbeTokenPaused:
		return check(
			"read_token_paused",
			StatusFail,
			fmt.Sprintf("PackageMaze paused %s, so it cannot read Feed %s (HTTP %d from %s).", source.Label(), feed.Slug(), result.StatusCode, target),
			result.Reason,
		).forFeed(feed)
	case ProbeFeedNotFound:
		return check(
			"feed_not_found",
			StatusFail,
			fmt.Sprintf("No %s Feed answers at %s (HTTP 404).", protocolLabel(protocol), target),
			fmt.Sprintf("Check the Organization and Feed names against PackageMaze. npm clients, Maven, and Gradle use the Feed Base URL %s; pip, uv, and Poetry use %s; NuGet clients use %s. See %s", feed.BaseURL, feed.SimpleURL(), feed.NuGetServiceIndexURL(), DocsFixAFailingInstall),
		).forFeed(feed)
	case ProbeThrottled:
		return check(
			"auth_attempts_throttled",
			StatusWarning,
			fmt.Sprintf("PackageMaze is throttling authentication attempts from this client (HTTP 429 from %s).", target),
			"Wait a minute before retrying; repeated rejected Tokens trigger the throttle.",
		).forFeed(feed)
	case ProbeUnavailable:
		return check(
			"packagemaze_unavailable",
			StatusWarning,
			fmt.Sprintf("PackageMaze answered HTTP %d from %s.", result.StatusCode, target),
			"Retry in a moment; this is not a repository configuration problem.",
		).forFeed(feed)
	case ProbeUnreachable:
		return check(
			"packagemaze_unreachable",
			StatusWarning,
			fmt.Sprintf("%s could not be reached: %v.", target, result.Err),
			"Check network access and proxy settings, then run maze doctor again or pass --offline.",
		).forFeed(feed)
	default:
		detail := fmt.Sprintf("HTTP %d", result.StatusCode)
		if result.Err != nil {
			detail = result.Err.Error()
		}
		return check(
			"unexpected_response",
			StatusWarning,
			fmt.Sprintf("%s answered unexpectedly (%s).", target, detail),
			"Run maze doctor again; if it persists, report the response to PackageMaze support.",
		).forFeed(feed)
	}
}

func rejectedFix(source tokensource.Source, feed Feed) string {
	if source.Kind == tokensource.KindProfile {
		return fmt.Sprintf("Run maze auth login --org %s --profile %s to replace that Token with one that can read Feed %s. See %s", source.Organization, source.Name, feed.Slug(), DocsFixAFailingInstall)
	}
	return fmt.Sprintf("Create a new Token with Read access to Feed %s, or rotate the existing one, and set %s to its Secret. See %s", feed.Slug(), source.Name, DocsFixAFailingInstall)
}
