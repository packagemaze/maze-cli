package publish

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	retryBaseURL     = "https://pkg.packagemaze.com"
	retryStatusURL   = retryBaseURL + "/your-org/npm/-/packagemaze/v1/publish-sessions/plan_123"
	retryCompleteURL = retryStatusURL + "/artifacts/attempt_123/complete"
	retryToken       = "plain-publish-token"
	createdBody      = `{"schema_version":1,"publish_session":{"id":"plan_123"},"plan":{"schema_version":1}}`
	processingBody   = `{"schema_version":1,"publish_session":{"id":"plan_123","state":"processing"}}`
	readyBody        = `{"schema_version":1,"publish_session":{"id":"plan_123","state":"ready"}}`
)

type answer struct {
	body       string
	err        error
	retryAfter string
	status     int
}

// scriptedPackageMaze answers in order, repeats its last answer, and runs on a
// clock that only sleeping moves.
type scriptedPackageMaze struct {
	answers   []answer
	bodies    []string
	cancelOn  int
	cancel    context.CancelFunc
	clock     time.Time
	perAnswer time.Duration
	sleeps    []time.Duration
	stderr    bytes.Buffer
}

func (s *scriptedPackageMaze) RoundTrip(request *http.Request) (*http.Response, error) {
	var body []byte
	if request.Body != nil {
		body, _ = io.ReadAll(request.Body)
	}
	next := s.answers[min(len(s.bodies), len(s.answers)-1)]
	s.bodies = append(s.bodies, string(body))
	s.clock = s.clock.Add(s.perAnswer)
	if next.err != nil {
		return nil, next.err
	}
	header := http.Header{}
	if next.retryAfter != "" {
		header.Set("Retry-After", next.retryAfter)
	}
	return &http.Response{StatusCode: next.status, Header: header, Body: io.NopCloser(strings.NewReader(next.body)), Request: request}, nil
}

func (s *scriptedPackageMaze) sleep(ctx context.Context, wait time.Duration) error {
	s.sleeps = append(s.sleeps, wait)
	if s.cancel != nil && len(s.sleeps) == s.cancelOn {
		s.cancel()
		return ctx.Err()
	}
	s.clock = s.clock.Add(wait)
	return nil
}

func (s *scriptedPackageMaze) client() *HTTPClient {
	s.clock = time.Date(2030, time.January, 2, 3, 4, 5, 0, time.UTC)
	client := NewClient(retryBaseURL, false, &http.Client{Transport: s})
	client.pace = pacer{now: func() time.Time { return s.clock }, sleep: s.sleep, stderr: &s.stderr}
	return client
}

func (s *scriptedPackageMaze) wait(ctx context.Context, timeoutSeconds int) (PublishSessionStatusResponse, error) {
	client := s.client()
	return waitForStatus(ctx, client, retryToken, WaitInstruction{URL: retryStatusURL, IntervalSeconds: 5, TimeoutSeconds: timeoutSeconds}, client.pace, sessionFinished)
}

func rateLimited(retryAfter string) answer {
	return answer{status: http.StatusTooManyRequests, retryAfter: retryAfter, body: `{"detail":"Too many publish requests."}`}
}

var rateLimitedRequests = []struct {
	name    string
	success answer
	send    func(context.Context, *HTTPClient) error
}{
	{"publish request", answer{status: http.StatusCreated, body: createdBody}, func(ctx context.Context, client *HTTPClient) error {
		response, err := client.CreateSession(ctx, "your-org/npm", retryToken, CreatePublishSessionRequest{PublicationRequestID: "publication_request_1"})
		if err == nil && response.PublishSession.ID != "plan_123" {
			return errors.New("CreateSession lost the Plan")
		}
		return err
	}},
	{"Artifact completion request", answer{status: http.StatusAccepted}, func(ctx context.Context, client *HTTPClient) error {
		return client.CompleteUpload(ctx, retryToken, CompletionInstruction{URL: retryCompleteURL}, UploadResult{PartCount: 1, UploadID: "upload_1"})
	}},
}

func TestRateLimitedRequestsWaitForRetryAfter(t *testing.T) {
	for _, request := range rateLimitedRequests {
		for _, test := range []struct {
			name       string
			retryAfter string
			want       time.Duration
		}{
			{"seconds", "60", time.Minute},
			{"future date", "Wed, 02 Jan 2030 03:04:50 GMT", 45 * time.Second},
			{"missing", "", time.Second},
			{"malformed", "soon", time.Second},
			{"negative", "-5", time.Second},
			{"zero", "0", time.Second},
			{"past date", "Wed, 02 Jan 2030 03:00:00 GMT", time.Second},
		} {
			t.Run(request.name+"/"+test.name, func(t *testing.T) {
				server := &scriptedPackageMaze{answers: []answer{rateLimited(test.retryAfter), request.success}}
				if err := request.send(context.Background(), server.client()); err != nil {
					t.Fatalf("send returned error: %v", err)
				}
				if !slices.Equal(server.sleeps, []time.Duration{test.want}) {
					t.Fatalf("sleeps = %v, want [%v]", server.sleeps, test.want)
				}
				if len(server.bodies) != 2 || server.bodies[0] != server.bodies[1] {
					t.Fatalf("request bodies = %q, want the same request twice", server.bodies)
				}
				want := "PackageMaze answered HTTP 429; waiting " + test.want.String() + " before retrying the " + request.name + "\n"
				if got := server.stderr.String(); got != want {
					t.Fatalf("stderr = %q, want %q", got, want)
				}
			})
		}
	}
}

func TestRateLimitedRequestsStopAtTheBound(t *testing.T) {
	for _, request := range rateLimitedRequests {
		for _, test := range []struct {
			name       string
			retryAfter string
			want       []time.Duration
		}{
			{"growing delay without Retry-After", "", []time.Duration{
				time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second,
				15 * time.Second, 15 * time.Second, 15 * time.Second, 15 * time.Second, 15 * time.Second, 15 * time.Second,
			}},
			{"repeated Retry-After", "50", []time.Duration{50 * time.Second, 50 * time.Second}},
			{"just inside", "119", []time.Duration{119 * time.Second}},
			{"at the bound", "120", nil},
			{"absurdly large", "99999999999999999", nil},
			{"distant date", "Fri, 31 Dec 9999 23:59:59 GMT", nil},
		} {
			t.Run(request.name+"/"+test.name, func(t *testing.T) {
				server := &scriptedPackageMaze{answers: []answer{rateLimited(test.retryAfter)}}
				err := request.send(context.Background(), server.client())
				var status *StatusError
				if !errors.As(err, &status) || status.StatusCode != http.StatusTooManyRequests {
					t.Fatalf("err = %v, want it to wrap the HTTP 429", err)
				}
				for _, want := range []string{"stopped retrying the " + request.name, "more than 2 minutes", "HTTP 429", "Too many publish requests."} {
					if !strings.Contains(err.Error(), want) {
						t.Fatalf("err = %q, want %q in it", err, want)
					}
				}
				if !slices.Equal(server.sleeps, test.want) {
					t.Fatalf("sleeps = %v, want %v", server.sleeps, test.want)
				}
			})
		}
	}
}

func TestRateLimitBoundCountsTheTimeRequestsTake(t *testing.T) {
	server := &scriptedPackageMaze{answers: []answer{rateLimited("60")}, perAnswer: 20 * time.Second}
	err := rateLimitedRequests[0].send(context.Background(), server.client())
	if err == nil || len(server.sleeps) != 1 {
		t.Fatalf("err = %v, sleeps = %v, want one wait and then the bound", err, server.sleeps)
	}
}

func TestRateLimitedRequestsStopWhenCancelledWhileWaiting(t *testing.T) {
	for _, request := range rateLimitedRequests {
		t.Run(request.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			server := &scriptedPackageMaze{answers: []answer{rateLimited("60")}, cancel: cancel, cancelOn: 1}
			if err := request.send(ctx, server.client()); !errors.Is(err, context.Canceled) {
				t.Fatalf("err = %v, want cancellation", err)
			}
			if len(server.bodies) != 1 {
				t.Fatalf("requests = %d, want none after cancellation", len(server.bodies))
			}
		})
	}
}

func TestRateLimitWaitsLeaveTheOneImmediateRetry(t *testing.T) {
	unavailable := answer{status: http.StatusServiceUnavailable}
	server := &scriptedPackageMaze{answers: []answer{unavailable, rateLimited("7"), unavailable}}
	err := rateLimitedRequests[0].send(context.Background(), server.client())
	var status *StatusError
	if !errors.As(err, &status) || status.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("err = %v, want the second HTTP 503", err)
	}
	if len(server.bodies) != 3 || !slices.Equal(server.sleeps, []time.Duration{7 * time.Second}) {
		t.Fatalf("requests = %d, sleeps = %v", len(server.bodies), server.sleeps)
	}
}

func TestRunReportsARateLimitWaitOnStderr(t *testing.T) {
	path := writeTempArtifact(t, "package-1.0.0.tgz", "artifact bytes")
	server := &scriptedPackageMaze{answers: []answer{rateLimited("60"), {status: http.StatusUnauthorized}}}
	server.client()
	_, _, err := Run(context.Background(), Config{Feed: "your-org/npm", Wait: true}, []string{path}, Dependencies{
		Env:        mapLookup(map[string]string{DefaultTokenEnv: retryToken}),
		HTTPClient: &http.Client{Transport: server},
		Now:        func() time.Time { return server.clock },
		Sleep:      server.sleep,
	}, &server.stderr)
	if err == nil || !strings.Contains(err.Error(), "rejected the publish Token") {
		t.Fatalf("err = %v, want the answer after the wait", err)
	}
	if got, want := server.stderr.String(), "PackageMaze answered HTTP 429; waiting 1m0s before retrying the publish request\n"; got != want {
		t.Fatalf("stderr = %q, want %q", got, want)
	}
	if !slices.Equal(server.sleeps, []time.Duration{time.Minute}) {
		t.Fatalf("sleeps = %v, want the injected Sleep once", server.sleeps)
	}
}

func TestWaitForStatusRecoversFromAFailedCheck(t *testing.T) {
	const interval = 5 * time.Second
	for _, test := range []struct {
		name    string
		failure answer
		want    time.Duration
	}{
		{"dropped connection", answer{err: syscall.ECONNRESET}, interval},
		{"timeout", answer{err: retryableNetError{msg: "timeout awaiting headers"}}, interval},
		{"truncated answer", answer{status: http.StatusOK, body: `{"schema_version":`}, interval},
		{"HTTP 408", answer{status: http.StatusRequestTimeout}, interval},
		{"HTTP 429 without Retry-After", rateLimited(""), interval},
		{"HTTP 429 with Retry-After", rateLimited("60"), time.Minute},
		{"HTTP 429 with a shorter Retry-After", rateLimited("1"), interval},
		{"HTTP 429 with a malformed Retry-After", rateLimited("soon"), interval},
		{"HTTP 500", answer{status: http.StatusInternalServerError}, interval},
		{"HTTP 502 ignores Retry-After", answer{status: http.StatusBadGateway, retryAfter: "60"}, interval},
		{"HTTP 503 with Retry-After", answer{status: http.StatusServiceUnavailable, retryAfter: "60"}, time.Minute},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := &scriptedPackageMaze{answers: []answer{
				{status: http.StatusOK, body: processingBody}, test.failure, test.failure, {status: http.StatusOK, body: readyBody},
			}}
			status, err := server.wait(context.Background(), 600)
			if err != nil || status.PublishSession.State != "ready" {
				t.Fatalf("status = %#v, err = %v, want ready", status, err)
			}
			if want := []time.Duration{interval, test.want, test.want}; !slices.Equal(server.sleeps, want) {
				t.Fatalf("sleeps = %v, want %v", server.sleeps, want)
			}
		})
	}
}

func TestWaitForStatusReportsEachOutageOnce(t *testing.T) {
	works := answer{status: http.StatusOK, body: processingBody}
	ready := answer{status: http.StatusOK, body: readyBody}
	badGateway := answer{status: http.StatusBadGateway, body: "sent " + retryToken}
	dropped := answer{err: errors.New("connection reset, sent " + retryToken)}
	unreadable := answer{status: http.StatusOK, body: `{"schema_version":`}
	line := func(kind string) string {
		return "PackageMaze status check failed (" + kind + "); maze keeps checking until the wait timeout\n"
	}
	for _, test := range []struct {
		name    string
		answers []answer
		want    string
	}{
		{"nothing fails", []answer{works, works, ready}, ""},
		{"the first check fails", []answer{badGateway, ready}, line("HTTP 502")},
		{"several failures in a row", []answer{works, badGateway, dropped, unreadable, ready}, line("HTTP 502")},
		{"a second outage after a recovery", []answer{dropped, dropped, works, unreadable, unreadable, ready}, line("network failure") + line("unreadable answer")},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := &scriptedPackageMaze{answers: test.answers}
			if _, err := server.wait(context.Background(), 600); err != nil {
				t.Fatalf("waitForStatus returned error: %v", err)
			}
			if got := server.stderr.String(); got != test.want {
				t.Fatalf("stderr = %q, want %q", got, test.want)
			}
		})
	}

	t.Run("a final failure", func(t *testing.T) {
		server := &scriptedPackageMaze{answers: []answer{{status: http.StatusUnauthorized}}}
		if _, err := server.wait(context.Background(), 600); err == nil || server.stderr.Len() != 0 {
			t.Fatalf("err = %v, stderr = %q, want no promise to keep checking", err, server.stderr.String())
		}
	})
}

func TestWaitForStatusStopsAtOnceOnAFinalFailure(t *testing.T) {
	refused := &tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}
	for _, test := range []struct {
		name    string
		failure answer
		want    string
	}{
		{"HTTP 401", answer{status: http.StatusUnauthorized}, "rejected the publish Token"},
		{"HTTP 403", answer{status: http.StatusForbidden}, "rejected the publish Token"},
		{"HTTP 404", answer{status: http.StatusNotFound}, "HTTP 404"},
		{"refused certificate", answer{err: refused}, "certificate"},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := &scriptedPackageMaze{answers: []answer{test.failure}}
			_, err := server.wait(context.Background(), 600)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("err = %v, want %q in it", err, test.want)
			}
			if len(server.bodies) != 1 || len(server.sleeps) != 0 {
				t.Fatalf("requests = %d, sleeps = %v, want one request", len(server.bodies), server.sleeps)
			}
		})
	}

	t.Run("URL that fails validation", func(t *testing.T) {
		server := &scriptedPackageMaze{answers: []answer{{status: http.StatusOK, body: readyBody}}}
		client := server.client()
		for _, statusURL := range []string{"http://pkg.packagemaze.com/status", "https://elsewhere.example/status"} {
			_, err := waitForStatus(context.Background(), client, retryToken, WaitInstruction{URL: statusURL}, client.pace, sessionFinished)
			if err == nil || len(server.bodies) != 0 || len(server.sleeps) != 0 {
				t.Fatalf("%s: err = %v, requests = %d, sleeps = %v", statusURL, err, len(server.bodies), server.sleeps)
			}
		}
	})
}

func TestWaitForStatusStopsWhenCancelled(t *testing.T) {
	t.Run("while waiting after a failed check", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		server := &scriptedPackageMaze{answers: []answer{rateLimited("60")}, cancel: cancel, cancelOn: 1}
		if _, err := server.wait(ctx, 600); !errors.Is(err, context.Canceled) || len(server.bodies) != 1 {
			t.Fatalf("err = %v, requests = %d", err, len(server.bodies))
		}
	})
	t.Run("during a check", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		server := &scriptedPackageMaze{answers: []answer{{status: http.StatusBadGateway}}}
		if _, err := server.wait(ctx, 600); !errors.Is(err, context.Canceled) || len(server.sleeps) != 0 {
			t.Fatalf("err = %v, sleeps = %v", err, server.sleeps)
		}
	})
}

func TestWaitForStatusSaysTheResultIsUnknownAtTheDeadline(t *testing.T) {
	for _, test := range []struct {
		name    string
		failure answer
		sleeps  []time.Duration
		want    string
	}{
		{"HTTP 502", answer{status: http.StatusBadGateway}, []time.Duration{5 * time.Second, 5 * time.Second, 2 * time.Second}, "HTTP 502"},
		{"dropped connection", answer{err: errors.New("connection reset, sent " + retryToken)}, []time.Duration{5 * time.Second, 5 * time.Second, 2 * time.Second}, "connection reset"},
		{"Retry-After past the deadline", rateLimited("99999999999999999"), []time.Duration{12 * time.Second}, "HTTP 429"},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := &scriptedPackageMaze{answers: []answer{test.failure}}
			_, err := server.wait(context.Background(), 12)
			if err == nil || !strings.HasPrefix(err.Error(), "the publish result is unknown") || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("err = %v, want an unknown result and %q", err, test.want)
			}
			if strings.Contains(err.Error(), retryToken) {
				t.Fatalf("Token leaked: %q", err)
			}
			if !slices.Equal(server.sleeps, test.sleeps) {
				t.Fatalf("sleeps = %v, want %v", server.sleeps, test.sleeps)
			}
		})
	}
}

func TestWaitForStatusKeepsTheTimeoutErrorWhenTheLastCheckWorked(t *testing.T) {
	server := &scriptedPackageMaze{answers: []answer{{status: http.StatusBadGateway}, {status: http.StatusOK, body: processingBody}}}
	_, err := server.wait(context.Background(), 12)
	if err == nil || !strings.Contains(err.Error(), "did not reach ready before the wait timeout") {
		t.Fatalf("err = %v, want the wait timeout", err)
	}
}
