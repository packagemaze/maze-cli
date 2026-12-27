package publish

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"

	"github.com/packagemaze/maze-cli/internal/servertext"
)

const (
	stateError      = "error"
	stateNotStarted = "not_started"
	stateReady      = "ready"
	stateUnknown    = "unknown"
)

// release is what PackageMaze publishes completely or not at all. files are
// positions in its batch.
type release struct {
	files []int
	label string
}

// batch is the content of one Publish Session.
type batch struct {
	facts    []ArtifactFact
	paths    []string
	releases []release
}

// SessionResult is one Publish Session of a command that needed several.
type SessionResult struct {
	Filename string `json:"filename,omitempty"`
	// Packages names the releases of a session that holds more than one file.
	Packages         []string         `json:"packages,omitempty"`
	PublishApproval  *PublishApproval `json:"publish_approval,omitempty"`
	PublishSessionID string           `json:"publish_session_id"`
	Resumed          bool             `json:"resumed,omitempty"`
	State            string           `json:"state"`
}

// sessionObserver remembers which files PackageMaze may have, which decides
// whether a failure leaves the result of a release unknown.
type sessionObserver struct {
	Client
	mu        sync.Mutex
	delivered map[string]bool
	session   CreatePublishSessionResponse
}

func (o *sessionObserver) CreateSession(ctx context.Context, feed string, token string, request CreatePublishSessionRequest) (CreatePublishSessionResponse, error) {
	session, err := o.Client.CreateSession(ctx, feed, token, request)
	o.session = session
	return session, err
}

func (o *sessionObserver) CompleteUpload(ctx context.Context, token string, completion CompletionInstruction, upload UploadResult) error {
	err := o.Client.CompleteUpload(ctx, token, completion, upload)
	var status *StatusError
	refused := errors.As(err, &status) && status.StatusCode < http.StatusInternalServerError && !retryablePackageMazeRequestError(ctx, err)
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.delivered == nil {
		o.delivered = map[string]bool{}
	}
	o.delivered[completion.URL] = !refused
	return err
}

func (o *sessionObserver) mayHave(files []int) bool {
	for _, file := range files {
		if file >= len(o.session.Plan.Artifacts) || !o.delivered[o.session.Plan.Artifacts[file].Completion.URL] {
			return false
		}
	}
	return true
}

// publishBatches sends one Publish Session after another and stops at the first
// one that fails. Within a session, the other releases stay published.
func (r sessionRun) publishBatches(ctx context.Context, batches []batch) (Result, error) {
	count := 0
	for _, batch := range batches {
		count += len(batch.releases)
	}
	total := Result{State: stateReady}
	position := 0
	report := func(release release, outcome string) {
		position++
		_, _ = fmt.Fprintf(r.reporter, "%d of %d: %s %s\n", position, count, servertext.Line(release.label), outcome)
	}
	for index, batch := range batches {
		observer := &sessionObserver{Client: r.client}
		var result Result
		err := r.tokenStillValid()
		if err == nil {
			result, err = r.publish(ctx, observer, batch.paths, batch.facts, everyFileFinished)
		}
		artifacts := batchArtifacts(batch, result)
		sessionState := result.State
		failed, unknown := false, false
		for _, release := range batch.releases {
			state, outcome := releaseOutcome(release, artifacts, observer, result, err)
			report(release, outcome)
			failed = failed || outcome == outcomeFailed
			unknown = unknown || outcome == outcomeUnknown
			for _, file := range release.files {
				if artifacts[file].State == "" {
					artifacts[file].State = state
				}
			}
		}
		if sessionState == "" {
			sessionState = stateError
			if unknown && !failed {
				sessionState = stateUnknown
			}
		}
		total.Artifacts = append(total.Artifacts, artifacts...)
		if session := observer.session.PublishSession; session.ID != "" {
			total.ArtifactProtocol = firstNonEmpty(session.ArtifactProtocol, total.ArtifactProtocol)
			total.PublishSessionID = session.ID
			total.Resumed = total.Resumed || session.Resumed
			if len(batches) == 1 {
				total.PublishApproval = result.PublishApproval
			} else {
				entry := batch.sessionResult(session.ID, session.Resumed, sessionState)
				entry.PublishApproval = result.PublishApproval
				total.PublishSessions = append(total.PublishSessions, entry)
			}
		}
		if err == nil {
			if result.State != stateReady {
				total.State = result.State
			}
			continue
		}
		total.State = stateError
		if unknown && !failed {
			total.State = stateUnknown
		}
		for _, rest := range batches[index+1:] {
			for _, release := range rest.releases {
				report(release, "not started")
			}
			for _, artifact := range batchArtifacts(rest, Result{}) {
				artifact.State = stateNotStarted
				total.Artifacts = append(total.Artifacts, artifact)
			}
		}
		var status *StatusError
		if index > 0 && errors.As(err, &status) && status.StatusCode == http.StatusUnauthorized {
			err = fmt.Errorf("the Token worked for the Publish Session before this one and is refused now, so it has probably expired; get a new Token: %w", err)
		}
		hint := "When the cause is fixed, run the same command again"
		if total.State == stateUnknown {
			hint = "Run the same command again to learn the result"
		}
		return total, fmt.Errorf("%s%w\n%s: a package that already arrived is not published twice", batch.errorPrefix(index, len(batches)), err, hint)
	}
	return total, nil
}

// everyFileFinished waits longer than sessionFinished: a session is in error as
// soon as one file failed, while files of other releases can still be published.
func everyFileFinished(status PublishSessionStatusResponse) bool {
	return sessionFinished(status) && !slices.ContainsFunc(status.Artifacts, func(artifact ArtifactStatus) bool {
		return artifact.State != stateReady && artifact.State != stateError
	})
}

func (b batch) sessionResult(id string, resumed bool, state string) SessionResult {
	session := SessionResult{PublishSessionID: id, Resumed: resumed, State: state}
	if len(b.facts) == 1 {
		session.Filename = b.facts[0].Filename
		return session
	}
	for _, release := range b.releases {
		session.Packages = append(session.Packages, release.label)
	}
	return session
}

func (b batch) errorPrefix(index int, batches int) string {
	switch {
	case len(b.releases) == 1:
		return servertext.Line(b.releases[0].label) + ": "
	case batches > 1:
		return fmt.Sprintf("Publish Session %d of %d: ", index+1, batches)
	default:
		return ""
	}
}

// batchArtifacts lists every file of the batch in its own order and under the
// name maze read, with what PackageMaze reported for it. PackageMaze reports the
// files in the order they were sent. Releases can share a file name, so without
// that order a file is found by its release as well.
func batchArtifacts(batch batch, result Result) []ArtifactResult {
	type identity struct{ filename, name, version string }
	reported := map[identity]ArtifactResult{}
	for _, artifact := range result.Artifacts {
		reported[identity{artifact.Filename, artifact.PackageName, artifact.PackageVersion}] = artifact
	}
	ordered := len(result.Artifacts) == len(batch.facts)
	for index := 0; ordered && index < len(batch.facts); index++ {
		ordered = result.Artifacts[index].Filename == batch.facts[index].Filename
	}
	artifacts := make([]ArtifactResult, 0, len(batch.facts))
	for index, fact := range batch.facts {
		artifact := reported[identity{fact.Filename, fact.PackageName, fact.PackageVersion}]
		if ordered {
			artifact = result.Artifacts[index]
		}
		artifact.Filename, artifact.PackageName, artifact.PackageVersion = fact.Filename, fact.PackageName, fact.PackageVersion
		artifacts = append(artifacts, artifact)
	}
	return artifacts
}

const (
	outcomeFailed  = "failed"
	outcomeUnknown = "has an unknown result"
)

// releaseOutcome gives the state for files PackageMaze reported nothing about,
// and the words for the person.
func releaseOutcome(release release, artifacts []ArtifactResult, observer *sessionObserver, result Result, err error) (string, string) {
	approval := func(state string) bool {
		held := func(approval *PublishApproval) bool { return approval != nil && approval.State == state }
		return held(result.PublishApproval) || slices.ContainsFunc(release.files, func(file int) bool { return held(artifacts[file].PublishApproval) })
	}
	hasState := func(state string) bool {
		return slices.ContainsFunc(release.files, func(file int) bool { return artifacts[file].State == state })
	}
	every := !slices.ContainsFunc(release.files, func(file int) bool { return artifacts[file].State != stateReady })
	switch {
	case result.State == "":
		if observer.mayHave(release.files) {
			return stateUnknown, outcomeUnknown
		}
		return stateError, outcomeFailed
	case hasState(stateError) || (every && approval(PublishApprovalRejected)):
		return stateError, outcomeFailed
	case every && approval(PublishApprovalAwaiting):
		return stateReady, "waits for approval"
	case every:
		return stateReady, "published"
	case err != nil:
		return stateUnknown, outcomeUnknown
	default:
		return result.State, "sent, state " + servertext.Line(strings.TrimSpace(result.State))
	}
}
