package publish

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/packagemaze/maze-cli/internal/httpretry"
)

const (
	firstRateLimitDelay = time.Second
	maxRateLimitDelay   = 15 * time.Second
	// rateLimitWindow ends rate-limit retries 2 minutes after the first attempt.
	rateLimitWindow = 2 * time.Minute
)

type pacer struct {
	now    func() time.Time
	sleep  func(context.Context, time.Duration) error
	stderr io.Writer
}

func newPacer(deps Dependencies, stderr io.Writer) pacer {
	p := pacer{now: deps.Now, sleep: deps.Sleep, stderr: stderr}
	if p.now == nil {
		p.now = time.Now
	}
	if p.sleep == nil {
		p.sleep = sleepContext
	}
	return p
}

// send repeats a request PackageMaze can safely receive twice. While PackageMaze
// answers 429 it waits and tries again within rateLimitWindow; any other
// ambiguous or transient failure gets one immediate retry.
func (p pacer) send(ctx context.Context, name string, request func() error) error {
	deadline := p.now().Add(rateLimitWindow)
	delay := firstRateLimitDelay
	retriedAtOnce := false
	for {
		err := request()
		if err == nil || !retryablePackageMazeRequestError(ctx, err) {
			return err
		}
		var status *StatusError
		if !errors.As(err, &status) || status.StatusCode != http.StatusTooManyRequests {
			if retriedAtOnce {
				return err
			}
			retriedAtOnce = true
			continue
		}
		wait := max(delay, requestedDelay(err, p.now()))
		if wait >= deadline.Sub(p.now()) {
			return fmt.Errorf("maze stopped retrying the %s because the next attempt would come more than 2 minutes after the first; the last attempt failed: %w", name, err)
		}
		_, _ = fmt.Fprintf(p.stderr, "PackageMaze answered HTTP 429; waiting %s before retrying the %s\n", wait.Round(time.Second), name)
		if err := p.sleep(ctx, wait); err != nil {
			return err
		}
		delay = min(2*delay, maxRateLimitDelay)
	}
}

// requestedDelay is the Retry-After of a 429 or 503 answer, and zero or less
// when it asks for no wait.
func requestedDelay(err error, now time.Time) time.Duration {
	var status *StatusError
	if !errors.As(err, &status) {
		return 0
	}
	if status.StatusCode != http.StatusTooManyRequests && status.StatusCode != http.StatusServiceUnavailable {
		return 0
	}
	delay, _ := httpretry.RetryAfter(status.RetryAfter, now)
	return delay
}

// failureKind names a failure in fixed words, so it can carry neither a Token
// nor text from the server.
func failureKind(err error) string {
	var status *StatusError
	if errors.As(err, &status) {
		return fmt.Sprintf("HTTP %d", status.StatusCode)
	}
	var malformed *MalformedResponseError
	if errors.As(err, &malformed) {
		return "unreadable answer"
	}
	return "network failure"
}

func sleepContext(ctx context.Context, wait time.Duration) error {
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
