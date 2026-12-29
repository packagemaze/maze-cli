package publish

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/packagemaze/maze-cli/internal/ci"
	mazeendpoint "github.com/packagemaze/maze-cli/internal/endpoint"
	"github.com/packagemaze/maze-cli/internal/httpretry"
	"github.com/packagemaze/maze-cli/internal/keystore"
	"github.com/packagemaze/maze-cli/internal/servertext"
	"github.com/packagemaze/maze-cli/internal/tokensource"
	"github.com/packagemaze/maze-cli/internal/version"
)

const (
	DefaultPackageClientURL   = mazeendpoint.DefaultPackageClientURL
	DefaultTokenEnv           = mazeendpoint.DefaultTokenEnv
	defaultHTTPTimeout        = 30 * time.Second
	maxMultipartParts         = 10_000
	maxMultipartPartSizeBytes = 64 * 1024 * 1024
	maxConcurrentArtifacts    = 2
	maxWaitInterval           = 30 * time.Second
	maxWaitTimeout            = 30 * time.Minute
	minMultipartPartSizeBytes = 5 * 1024 * 1024
)

type Config struct {
	AllowInsecureLocalhost bool
	Feed                   string
	Format                 string
	JSONAlias              bool
	PackageClientURL       string
	PackageHint            string
	Profile                string
	StdinToken             bool
	Timeout                time.Duration
	TokenEnv               string
	TokenFile              string
	Verbose                bool
	VersionHint            string
	Wait                   bool
}

type Dependencies struct {
	Client               Client
	Command              string
	ConfigDir            func() (string, error)
	Env                  ci.LookupEnv
	HTTPClient           *http.Client
	Now                  func() time.Time
	PublicationRequestID func() (string, error)
	ResumeStore          PublicationResumeStore
	SecretStore          keystore.Store
	Sleep                func(context.Context, time.Duration) error
	Stdin                io.Reader
	Uploader             Uploader
}

func DefaultDependencies() Dependencies {
	return Dependencies{ResumeStore: NewDefaultPublicationResumeStore()}
}

type Client interface {
	CompleteUpload(context.Context, string, CompletionInstruction, UploadResult) error
	CreateSession(context.Context, string, string, CreatePublishSessionRequest) (CreatePublishSessionResponse, error)
	GetStatus(context.Context, string, string) (PublishSessionStatusResponse, error)
}

type Uploader interface {
	Upload(context.Context, PlannedArtifact, string, UploadOptions, io.Writer) (UploadResult, error)
}

type UploadOptions struct {
	Resume bool
}

type UploadResult struct {
	PartCount int
	UploadID  string
}

type artifactTransferCompletionUncertainError struct {
	cause error
}

func (e *artifactTransferCompletionUncertainError) Error() string {
	return "Artifact transfer completion could not be confirmed"
}

func (e *artifactTransferCompletionUncertainError) Unwrap() error {
	return e.cause
}

type Format string

const (
	FormatText Format = "text"
	FormatJSON Format = "json"
)

type ResolvedConfig struct {
	Config
	FormatValue Format
	Token       string
}

type ArtifactFact struct {
	ContentType string `json:"content_type"`
	Filename    string `json:"filename"`
	// PackageName and PackageVersion are set for .NET packages and Maven
	// releases, whose file names do not always tell the two apart.
	PackageName    string `json:"package_name,omitempty"`
	PackageVersion string `json:"package_version,omitempty"`
	SHA256         string `json:"sha256"`
	SizeBytes      int64  `json:"size_bytes"`
}

type ClientInfo struct {
	Capabilities []string `json:"capabilities"`
	Name         string   `json:"name"`
	Version      string   `json:"version,omitempty"`
}

type CreatePublishSessionRequest struct {
	Artifacts            []ArtifactFact    `json:"artifacts"`
	Client               ClientInfo        `json:"client"`
	Hints                map[string]string `json:"hints,omitempty"`
	PublicationRequestID string            `json:"publication_request_id"`
}

type CreatePublishSessionResponse struct {
	Plan           PublishPlan `json:"plan"`
	PublishSession struct {
		ArtifactProtocol string `json:"artifact_protocol"`
		ExpiresAt        string `json:"expires_at"`
		ID               string `json:"id"`
		Resumed          bool   `json:"resumed,omitempty"`
		State            string `json:"state"`
	} `json:"publish_session"`
	SchemaVersion int `json:"schema_version"`
}

type PublishPlan struct {
	Artifacts            []PlannedArtifact `json:"artifacts"`
	Capabilities         []string          `json:"capabilities"`
	Kind                 string            `json:"kind"`
	MaxArtifactSizeBytes int64             `json:"max_artifact_size_bytes"`
	SchemaVersion        int               `json:"schema_version"`
	Wait                 WaitInstruction   `json:"wait"`
}

type PlannedArtifact struct {
	Artifact             ArtifactFact          `json:"artifact"`
	ArtifactID           string                `json:"artifact_id"`
	Completion           CompletionInstruction `json:"completion"`
	PublicationAttemptID string                `json:"publication_attempt_id,omitempty"`
	Package              struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"package"`
	Upload struct {
		Kind          string `json:"kind"`
		PartSizeBytes int64  `json:"part_size_bytes"`
		UploadID      string `json:"upload_id,omitempty"`
		Target        struct {
			Bucket      string `json:"bucket"`
			Credentials struct {
				AccessKeyID     string `json:"access_key_id"`
				ExpiresAt       string `json:"expires_at"`
				SecretAccessKey string `json:"secret_access_key"`
				SessionToken    string `json:"session_token"`
			} `json:"credentials"`
			Endpoint  string `json:"endpoint"`
			ObjectKey string `json:"object_key"`
			Region    string `json:"region"`
		} `json:"target"`
		UploadSessionID string `json:"upload_session_id"`
	} `json:"upload"`
}

type CompletionInstruction struct {
	BodyFields []string `json:"body_fields"`
	Method     string   `json:"method"`
	URL        string   `json:"url"`
}

type WaitInstruction struct {
	IntervalSeconds int      `json:"interval_seconds"`
	Method          string   `json:"method"`
	TerminalStates  []string `json:"terminal_states"`
	TimeoutSeconds  int      `json:"timeout_seconds"`
	URL             string   `json:"url"`
}

type PublishSessionStatusResponse struct {
	Artifacts      []ArtifactStatus `json:"artifacts"`
	PublishSession struct {
		ID              string           `json:"id"`
		PublishApproval *PublishApproval `json:"publish_approval"`
		State           string           `json:"state"`
	} `json:"publish_session"`
	SchemaVersion int             `json:"schema_version"`
	Wait          WaitInstruction `json:"wait"`
}

type ArtifactStatus struct {
	Artifact ArtifactFact `json:"artifact"`
	Error    *Diagnostic  `json:"error"`
	Package  struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"package"`
	PublishApproval *PublishApproval `json:"publish_approval"`
	PublishJob      *struct {
		ID    string `json:"id"`
		State string `json:"state"`
	} `json:"publish_job"`
	State         string `json:"state"`
	UploadSession struct {
		ID    string `json:"id"`
		State string `json:"state"`
	} `json:"upload_session"`
}

// PublishApproval is present while a Feed's publish approval holds what a
// Publish Session published. A held Artifact still reports state "ready".
type PublishApproval struct {
	ApprovalURL string `json:"approval_url,omitempty"`
	// Number is passed through as PackageMaze sent it.
	Number json.RawMessage `json:"number,omitempty"`
	RunURL string          `json:"run_url,omitempty"`
	State  string          `json:"state"`
}

const (
	PublishApprovalAwaiting = "awaiting_approval"
	PublishApprovalRejected = "rejected"
)

// rejectedRunFailsPublish sets whether maze publish exits non-zero when an
// Organization Admin rejected the Run, so its versions will never be served.
// Pending a founder decision (packagemaze/packagemaze#5905).
const rejectedRunFailsPublish = true

func (approval PublishApproval) link() string {
	if link := safeApprovalLink(approval.RunURL); link != "" {
		return link
	}
	return safeApprovalLink(approval.ApprovalURL)
}

func safeApprovalLink(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	for _, r := range trimmed {
		if r < 0x21 || r > 0x7e {
			return ""
		}
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || !strings.EqualFold(parsed.Scheme, "https") || parsed.Host == "" || parsed.Hostname() == "" || parsed.User != nil {
		return ""
	}
	return servertext.Line(trimmed)
}

type Diagnostic struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Phase   string `json:"phase"`
}

type Result struct {
	Artifacts        []ArtifactResult `json:"artifacts"`
	ArtifactProtocol string           `json:"artifact_protocol,omitempty"`
	PublishApproval  *PublishApproval `json:"publish_approval,omitempty"`
	PublishSessionID string           `json:"publish_session_id"`
	// PublishSessions is set when the command needed more than one; the ID above
	// is then the last one started.
	PublishSessions []SessionResult `json:"publish_sessions,omitempty"`
	Resumed         bool            `json:"resumed,omitempty"`
	State           string          `json:"state"`
}

type ArtifactResult struct {
	DiagnosticCode  string           `json:"diagnostic_code,omitempty"`
	Filename        string           `json:"filename"`
	PackageName     string           `json:"package_name,omitempty"`
	PackageVersion  string           `json:"package_version,omitempty"`
	PublishApproval *PublishApproval `json:"publish_approval,omitempty"`
	State           string           `json:"state"`
}

type StatusError struct {
	StatusCode int
	Endpoint   string
	// Reason is the message PackageMaze gave in the response's detail; empty
	// when the response states none.
	Reason string
	// Detail is Reason, or else the response body.
	Detail string
	// RetryAfter is the response's Retry-After header, unparsed.
	RetryAfter string
}

func (e *StatusError) Error() string {
	detail := servertext.Line(e.Detail)
	if detail == "" {
		detail = http.StatusText(e.StatusCode)
	}
	if reason := servertext.Line(e.Reason); e.StatusCode == http.StatusForbidden && reason != "" {
		return fmt.Sprintf("PackageMaze refused the publish: %s", reason)
	}
	if e.StatusCode == http.StatusUnauthorized || e.StatusCode == http.StatusForbidden {
		return fmt.Sprintf("PackageMaze rejected the publish Token for this Feed: %s", detail)
	}
	if e.StatusCode >= 500 {
		return fmt.Sprintf("PackageMaze publish request failed with HTTP %d: %s", e.StatusCode, detail)
	}
	return fmt.Sprintf("PackageMaze publish request was rejected with HTTP %d: %s", e.StatusCode, detail)
}

type MalformedResponseError struct {
	Endpoint string
	Err      error
}

func (e *MalformedResponseError) Error() string {
	return fmt.Sprintf("PackageMaze publish response from %s was not valid JSON", servertext.Line(e.Endpoint))
}

func (e *MalformedResponseError) Unwrap() error {
	return e.Err
}

func Run(ctx context.Context, config Config, paths []string, deps Dependencies, stderr io.Writer) (Result, ResolvedConfig, error) {
	resolved, err := Resolve(config, deps)
	if err != nil {
		return Result{}, ResolvedConfig{}, err
	}
	if len(paths) == 0 {
		return Result{}, ResolvedConfig{}, fmt.Errorf("maze publish requires at least one path")
	}
	reporter := stderr
	if reporter == nil {
		reporter = io.Discard
	}
	batches, paths, facts, err := planPublish(resolved, paths, reporter)
	if err != nil {
		return Result{}, ResolvedConfig{}, err
	}
	progress := &lockedWriter{writer: reporter}
	pace := newPacer(deps, progress)
	client := deps.Client
	if client == nil {
		httpClient := deps.HTTPClient
		if httpClient == nil {
			httpClient = &http.Client{Timeout: resolved.Timeout}
		}
		packageMaze := NewClient(resolved.PackageClientURL, resolved.AllowInsecureLocalhost, httpClient)
		packageMaze.pace = pace
		client = packageMaze
	}
	uploader := deps.Uploader
	if uploader == nil {
		uploader = NewS3MultipartUploader()
	}
	run := sessionRun{client: client, deps: deps, pace: pace, progress: progress, reporter: reporter, resolved: resolved, uploader: uploader}
	var result Result
	if len(batches) > 0 {
		result, err = run.publishBatches(ctx, batches)
	} else {
		result, err = run.publish(ctx, client, paths, facts, sessionFinished)
	}
	if err != nil && len(result.Artifacts) == 0 {
		return result, ResolvedConfig{}, err
	}
	return result, resolved, err
}

// planPublish checks what the command names before anything is sent. It returns
// batches when PackageMaze needs more than one plain Publish Session or a
// release consists of several files, and otherwise the files of one session.
func planPublish(resolved ResolvedConfig, paths []string, reporter io.Writer) ([]batch, []string, []ArtifactFact, error) {
	for _, path := range paths {
		if info, err := os.Stat(path); err != nil || !info.IsDir() {
			continue
		}
		if len(paths) > 1 {
			return nil, nil, nil, fmt.Errorf("publish path %s is a directory; a Maven repository folder has to be the only path", servertext.Line(path))
		}
		if publishHints(resolved) != nil {
			return nil, nil, nil, fmt.Errorf("--package and --version do not apply to a Maven repository folder, which names its own releases")
		}
		batches, err := mavenBatches(path, reporter)
		return batches, nil, nil, err
	}
	packages, err := selectNuGetPackages(paths, reporter)
	if err != nil {
		return nil, nil, nil, err
	}
	if len(packages) == 0 {
		facts, err := fileFacts(paths)
		return nil, paths, facts, err
	}
	if len(packages) > 1 && publishHints(resolved) != nil {
		return nil, nil, nil, fmt.Errorf("--package and --version describe one package, and the command names %d", len(packages))
	}
	facts, err := nugetFacts(packages)
	if err != nil {
		return nil, nil, nil, err
	}
	if len(packages) == 1 {
		return nil, packages, facts, nil
	}
	return nugetBatches(packages, facts), nil, nil, nil
}

// sessionRun is what every Publish Session of one command shares.
type sessionRun struct {
	client   Client
	deps     Dependencies
	pace     pacer
	progress io.Writer
	reporter io.Writer
	resolved ResolvedConfig
	uploader Uploader
}

// tokenStillValid looks a saved profile up again, because its Token can expire
// while earlier packages are sent. No other source states an expiry.
func (r sessionRun) tokenStillValid() error {
	if r.resolved.TokenFile != "" || r.resolved.StdinToken {
		return nil
	}
	_, err := acquireToken(r.resolved.Config, r.deps)
	return err
}

// publish sends facts, read from paths, in one Publish Session, and waits until
// finished says its status is final.
func (r sessionRun) publish(ctx context.Context, client Client, paths []string, facts []ArtifactFact, finished func(PublishSessionStatusResponse) bool) (Result, error) {
	deps, reporter, resolved := r.deps, r.reporter, r.resolved
	request := CreatePublishSessionRequest{
		Artifacts: facts,
		Client: ClientInfo{
			Capabilities: []string{
				"s3_multipart_upload_v1",
				"s3_multipart_completion_v1",
				"publish_session_status_v1",
				"prepared_s3_multipart_upload_v1",
			},
			Name:    firstNonEmpty(deps.Command, "maze"),
			Version: version.Version,
		},
		Hints: publishHints(resolved),
	}
	requestID, resumeKey, err := resolvePublicationRequestIdentity(resolved, request, deps)
	if err != nil {
		return Result{}, err
	}
	request.PublicationRequestID = requestID
	session, err := client.CreateSession(ctx, resolved.Feed, resolved.Token, request)
	if err != nil {
		return Result{}, err
	}
	if err := validatePlan(session, resolved, facts); err != nil {
		return Result{}, err
	}
	if err := updatePublicationResumeExpiry(deps.ResumeStore, resumeKey, requestID, session.PublishSession.ExpiresAt, dependencyNow(deps)); err != nil {
		return Result{}, err
	}
	for _, artifact := range session.Plan.Artifacts {
		if _, err := fmt.Fprintf(reporter, "Uploading %s\n", servertext.Line(artifact.Artifact.Filename)); err != nil {
			return Result{}, err
		}
	}
	if err := transferPlannedArtifacts(ctx, client, r.uploader, resolved.Token, session, paths, r.progress); err != nil {
		return Result{}, err
	}

	status := PublishSessionStatusResponse{
		Artifacts:     sessionArtifactStatuses(session.Plan.Artifacts),
		SchemaVersion: 1,
	}
	status.PublishSession.ID = session.PublishSession.ID
	status.PublishSession.State = session.PublishSession.State
	if resolved.Wait {
		if _, err := fmt.Fprintln(reporter, "Waiting for PackageMaze publish status"); err != nil {
			return Result{}, err
		}
		status, err = waitForStatus(ctx, client, resolved.Token, session.Plan.Wait, r.pace, finished)
		if err != nil {
			return Result{}, err
		}
	} else {
		statusURL := session.Plan.Wait.URL
		if strings.TrimSpace(statusURL) != "" {
			if latest, err := client.GetStatus(ctx, resolved.Token, statusURL); err == nil {
				status = latest
			}
		}
	}
	result := resultFromStatus(status, session)
	if result.State == "ready" || result.State == "error" {
		if err := clearPublicationResume(deps.ResumeStore, resumeKey, requestID); err != nil {
			return result, err
		}
	}
	if result.State == "error" {
		return result, publishStatusError(status)
	}
	return result, reportPublishApproval(result, reporter)
}

// reportPublishApproval says which versions publish approval holds. A version
// awaiting approval is a successful publish; a rejected Run is not.
func reportPublishApproval(result Result, reporter io.Writer) error {
	var rejected []string
	for _, held := range heldVersions(result) {
		label := servertext.Line(held.label)
		link := held.approval.link()
		switch held.approval.State {
		case PublishApprovalAwaiting:
			var err error
			if link != "" {
				_, err = fmt.Fprintf(reporter, "%s is waiting for an Organization Admin's approval: %s\n", label, link)
			} else {
				_, err = fmt.Fprintf(reporter, "%s is waiting for an Organization Admin's approval\n", label)
			}
			if err != nil {
				return err
			}
		case PublishApprovalRejected:
			if link != "" {
				rejected = append(rejected, fmt.Sprintf("%s will not be published: an Organization Admin rejected its Run: %s", label, link))
			} else {
				rejected = append(rejected, fmt.Sprintf("%s will not be published: an Organization Admin rejected its Run", label))
			}
		}
	}
	if len(rejected) == 0 {
		return nil
	}
	message := strings.Join(rejected, "\n")
	if rejectedRunFailsPublish {
		return errors.New(message)
	}
	_, err := fmt.Fprintln(reporter, message)
	return err
}

type heldVersion struct {
	approval PublishApproval
	label    string
}

// heldVersions lists each held package version once: a wheel and an sdist of
// one release share a single approval.
func heldVersions(result Result) []heldVersion {
	var held []heldVersion
	seen := map[string]bool{}
	for _, artifact := range result.Artifacts {
		approval := artifact.PublishApproval
		if approval == nil {
			approval = result.PublishApproval
		}
		if approval == nil {
			continue
		}
		label := artifactLabel(artifact)
		if key := approval.State + " " + label; !seen[key] {
			seen[key] = true
			held = append(held, heldVersion{approval: *approval, label: label})
		}
	}
	return held
}

func artifactLabel(artifact ArtifactResult) string {
	name := servertext.Line(artifact.PackageName)
	packageVersion := servertext.Line(artifact.PackageVersion)
	if name == "" || packageVersion == "" {
		return servertext.Line(artifact.Filename)
	}
	return packageLabel(name, packageVersion)
}

// packageLabel writes a release as its own tools do: a Maven name already has a
// colon in it, which no other Artifact Protocol allows.
func packageLabel(name string, packageVersion string) string {
	if strings.Contains(name, ":") {
		return name + ":" + packageVersion
	}
	return name + "@" + packageVersion
}

type artifactTransferResult struct {
	err   error
	index int
}

func transferPlannedArtifacts(ctx context.Context, client Client, uploader Uploader, token string, session CreatePublishSessionResponse, paths []string, progress io.Writer) error {
	transferCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	jobs := make(chan int, len(paths))
	results := make(chan artifactTransferResult, len(paths))
	for index := range paths {
		jobs <- index
	}
	close(jobs)
	workerCount := min(maxConcurrentArtifacts, len(paths))
	var workers sync.WaitGroup
	workers.Add(workerCount)
	for range workerCount {
		go func() {
			defer workers.Done()
			for index := range jobs {
				if err := transferCtx.Err(); err != nil {
					results <- artifactTransferResult{err: err, index: index}
					continue
				}
				err := transferOnePlannedArtifact(
					transferCtx,
					client,
					uploader,
					token,
					session.Plan.Artifacts[index],
					paths[index],
					session.PublishSession.Resumed,
					progress,
				)
				if err != nil {
					cancel()
				}
				results <- artifactTransferResult{err: err, index: index}
			}
		}()
	}
	workers.Wait()
	close(results)
	errorsByArtifact := make([]error, len(paths))
	for result := range results {
		errorsByArtifact[result.index] = result.err
	}
	for _, err := range errorsByArtifact {
		if err != nil && !errors.Is(err, context.Canceled) {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	for _, err := range errorsByArtifact {
		if err != nil {
			return err
		}
	}
	return nil
}

func transferOnePlannedArtifact(ctx context.Context, client Client, uploader Uploader, token string, artifact PlannedArtifact, path string, resumed bool, progress io.Writer) error {
	upload, uploadErr := uploader.Upload(ctx, artifact, path, UploadOptions{Resume: resumed}, progress)
	if uploadErr != nil {
		var uncertain *artifactTransferCompletionUncertainError
		if !errors.As(uploadErr, &uncertain) {
			return fmt.Errorf("upload %s: %w", servertext.Line(artifact.Artifact.Filename), uploadErr)
		}
	}
	if err := client.CompleteUpload(ctx, token, artifact.Completion, upload); err != nil {
		if uploadErr != nil {
			return fmt.Errorf("PackageMaze could not confirm the Artifact transfer: %w", err)
		}
		return err
	}
	return nil
}

type lockedWriter struct {
	mu     sync.Mutex
	writer io.Writer
}

func (w *lockedWriter) Write(content []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.writer.Write(content)
}

func resolvePublicationRequestIdentity(resolved ResolvedConfig, request CreatePublishSessionRequest, deps Dependencies) (string, string, error) {
	publicationRequestID := deps.PublicationRequestID
	if publicationRequestID == nil {
		publicationRequestID = newPublicationRequestID
	}
	requestID, err := publicationRequestID()
	if err != nil {
		return "", "", fmt.Errorf("create publication request identity: %w", err)
	}
	requestID = strings.TrimSpace(requestID)
	if requestID == "" || len(requestID) > 1_024 || strings.ContainsAny(requestID, "\r\n\x00") {
		return "", "", fmt.Errorf("publication request identity is invalid")
	}
	if deps.ResumeStore == nil {
		return requestID, "", nil
	}
	key, err := publicationResumeKey(resolved.PackageClientURL, resolved.Feed, request)
	if err != nil {
		return "", "", fmt.Errorf("prepare local publish recovery: %w", err)
	}
	now := dependencyNow(deps)
	record, _, err := deps.ResumeStore.CreateOrAdopt(key, PublicationResumeRecord{
		CreatedAt:    now.Format(time.RFC3339),
		ExpiresAt:    now.Add(time.Hour).Format(time.RFC3339),
		Schema:       publicationResumeRecordSchema,
		SubmissionID: requestID,
	}, now)
	if err != nil {
		return "", "", err
	}
	return record.SubmissionID, key, nil
}

func updatePublicationResumeExpiry(store PublicationResumeStore, key string, submissionID string, expiresAt string, now time.Time) error {
	if store == nil {
		return nil
	}
	parsed, err := time.Parse(time.RFC3339, expiresAt)
	if err != nil || !parsed.After(now) {
		return fmt.Errorf("PackageMaze publish plan expiry is invalid")
	}
	if err := store.UpdateExpiry(key, submissionID, parsed.UTC().Format(time.RFC3339)); err != nil {
		return err
	}
	return nil
}

func dependencyNow(deps Dependencies) time.Time {
	if deps.Now != nil {
		return deps.Now().UTC().Truncate(time.Second)
	}
	return time.Now().UTC().Truncate(time.Second)
}

func clearPublicationResume(store PublicationResumeStore, key string, submissionID string) error {
	if store == nil {
		return nil
	}
	return store.Remove(key, submissionID)
}

func Resolve(config Config, deps Dependencies) (ResolvedConfig, error) {
	env := deps.Env
	if env == nil {
		env = ci.DefaultLookupEnv
	}
	config.PackageClientURL = mazeendpoint.ResolvePackageClientURL(config.PackageClientURL, env)
	config.TokenEnv = firstNonEmpty(config.TokenEnv, DefaultTokenEnv)
	if config.Timeout == 0 {
		config.Timeout = 30 * time.Second
	}
	if config.Wait == false {
		// The zero value intentionally means no wait only after cobra has bound it.
	}
	if config.JSONAlias {
		if strings.TrimSpace(config.Format) != "" && strings.TrimSpace(config.Format) != string(FormatText) {
			return ResolvedConfig{}, fmt.Errorf("--json cannot be combined with --format")
		}
		config.Format = string(FormatJSON)
	}
	format, err := parseFormat(config.Format)
	if err != nil {
		return ResolvedConfig{}, err
	}
	if _, _, ok := mazeendpoint.SplitFeedSlug(config.Feed); !ok {
		return ResolvedConfig{}, fmt.Errorf("--feed must be in org/feed form")
	}
	if err := mazeendpoint.ValidateURL("package-client-url", config.PackageClientURL, config.AllowInsecureLocalhost); err != nil {
		return ResolvedConfig{}, err
	}
	if config.Timeout <= 0 {
		return ResolvedConfig{}, fmt.Errorf("--timeout must be positive")
	}
	if config.TokenFile != "" && config.StdinToken {
		return ResolvedConfig{}, fmt.Errorf("choose either --token-file or --token-stdin, not both")
	}
	token, err := acquireToken(config, deps)
	if err != nil {
		return ResolvedConfig{}, err
	}
	config.Feed = strings.TrimSpace(config.Feed)
	return ResolvedConfig{Config: config, FormatValue: format, Token: token}, nil
}

func Write(result Result, format Format, writer io.Writer) error {
	if writer == nil {
		writer = io.Discard
	}
	switch format {
	case "", FormatText:
		sessions := result.PublishSessions
		if len(sessions) == 0 {
			sessions = []SessionResult{{PublishSessionID: result.PublishSessionID, Resumed: result.Resumed, State: result.State}}
		}
		for _, session := range sessions {
			resumed := ""
			if session.Resumed {
				resumed = " resumed"
			}
			if _, err := fmt.Fprintf(writer, "Publish Session %s %s%s\n", servertext.Line(session.PublishSessionID), servertext.Line(session.State), resumed); err != nil {
				return err
			}
		}
		for _, artifact := range result.Artifacts {
			label := servertext.Line(artifact.PackageName)
			if packageVersion := servertext.Line(artifact.PackageVersion); packageVersion != "" {
				label = packageLabel(label, packageVersion)
			}
			if label == "" {
				label = "package pending"
			}
			if _, err := fmt.Fprintf(writer, "%s %s %s\n", servertext.Line(artifact.Filename), servertext.Line(artifact.State), label); err != nil {
				return err
			}
		}
		return nil
	case FormatJSON:
		encoder := json.NewEncoder(writer)
		encoder.SetIndent("", "  ")
		return encoder.Encode(result)
	default:
		return fmt.Errorf("format must be text or json")
	}
}

func fileFacts(paths []string) ([]ArtifactFact, error) {
	facts := make([]ArtifactFact, 0, len(paths))
	for _, path := range paths {
		info, err := os.Stat(path)
		if err != nil {
			return nil, fmt.Errorf("inspect %s: %w", path, err)
		}
		if info.IsDir() {
			return nil, fmt.Errorf("publish path %s is a directory", path)
		}
		file, err := os.Open(path)
		if err != nil {
			return nil, fmt.Errorf("open %s: %w", path, err)
		}
		hasher := sha256.New()
		_, copyErr := io.Copy(hasher, file)
		closeErr := file.Close()
		if copyErr != nil {
			return nil, fmt.Errorf("hash %s: %w", path, copyErr)
		}
		if closeErr != nil {
			return nil, fmt.Errorf("close %s: %w", path, closeErr)
		}
		facts = append(facts, ArtifactFact{
			ContentType: contentTypeForPath(path),
			Filename:    filepath.Base(path),
			SHA256:      hex.EncodeToString(hasher.Sum(nil)),
			SizeBytes:   info.Size(),
		})
	}
	return facts, nil
}

func contentTypeForPath(path string) string {
	if hasExtension(path, nugetPackageExtension) {
		return "application/octet-stream"
	}
	if contentType := mime.TypeByExtension(filepath.Ext(path)); strings.TrimSpace(contentType) != "" {
		return contentType
	}
	return "application/octet-stream"
}

func newPublicationRequestID() (string, error) {
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", err
	}
	return "publication_request_" + hex.EncodeToString(random[:]), nil
}

func boundedSeconds(seconds int, defaultDuration time.Duration, maxDuration time.Duration) time.Duration {
	if seconds <= 0 {
		return defaultDuration
	}
	maxSeconds := int64(maxDuration / time.Second)
	if int64(seconds) > maxSeconds {
		return maxDuration
	}
	return time.Duration(seconds) * time.Second
}

func sessionFinished(status PublishSessionStatusResponse) bool {
	return status.PublishSession.State == "ready" || status.PublishSession.State == "error"
}

func waitForStatus(ctx context.Context, client Client, token string, wait WaitInstruction, pace pacer, finished func(PublishSessionStatusResponse) bool) (PublishSessionStatusResponse, error) {
	if strings.TrimSpace(wait.URL) == "" {
		return PublishSessionStatusResponse{}, fmt.Errorf("PackageMaze publish plan did not include a status URL")
	}
	interval := boundedSeconds(wait.IntervalSeconds, 2*time.Second, maxWaitInterval)
	timeout := boundedSeconds(wait.TimeoutSeconds, maxWaitTimeout, maxWaitTimeout)
	deadline := pace.now().Add(timeout)
	failing := false
	var last PublishSessionStatusResponse
	for {
		status, err := client.GetStatus(ctx, token, wait.URL)
		waitDuration := interval
		if err != nil {
			if ctx.Err() != nil {
				return PublishSessionStatusResponse{}, ctx.Err()
			}
			if !retryablePackageMazeRequestError(ctx, err) {
				return PublishSessionStatusResponse{}, err
			}
			waitDuration = max(interval, requestedDelay(err, pace.now()))
		} else {
			if finished(status) {
				return status, nil
			}
			last = status
		}
		remaining := deadline.Sub(pace.now())
		if remaining <= 0 {
			if last.PublishSession.State == "error" {
				return last, nil
			}
			if err != nil {
				return PublishSessionStatusResponse{}, fmt.Errorf("the publish result is unknown: maze could not read the status before the wait timeout, and PackageMaze may still finish the publish; the last status check failed: %w", err)
			}
			return status, fmt.Errorf("PackageMaze publish did not reach ready before the wait timeout")
		}
		if err != nil && !failing {
			_, _ = fmt.Fprintf(pace.stderr, "PackageMaze status check failed (%s); maze keeps checking until the wait timeout\n", failureKind(err))
		}
		failing = err != nil
		if err := pace.sleep(ctx, min(waitDuration, remaining)); err != nil {
			return status, err
		}
	}
}

func validatePlan(response CreatePublishSessionResponse, config ResolvedConfig, facts []ArtifactFact) error {
	if response.SchemaVersion != 1 || response.Plan.SchemaVersion != 1 {
		return fmt.Errorf("PackageMaze publish plan version is unsupported")
	}
	if response.Plan.Kind != "package_publish_plan" {
		return fmt.Errorf("PackageMaze publish plan kind is unsupported")
	}
	if !containsString(response.Plan.Capabilities, "prepared_s3_multipart_upload_v1") {
		return fmt.Errorf("PackageMaze publish plan does not support prepared Artifact transfer")
	}
	if !validPlanIdentifier(response.PublishSession.ID) {
		return fmt.Errorf("PackageMaze publish plan session identifier is invalid")
	}
	if len(response.Plan.Artifacts) != len(facts) {
		return fmt.Errorf("PackageMaze publish plan returned %d artifacts for %d local paths", len(response.Plan.Artifacts), len(facts))
	}
	if strings.TrimSpace(response.Plan.Wait.URL) != "" {
		if err := validateStatusPlanURL(config, response); err != nil {
			return err
		}
	}
	for index, artifact := range response.Plan.Artifacts {
		if artifact.Upload.Kind != "s3_multipart_upload_v1" {
			return fmt.Errorf("PackageMaze publish plan upload kind is unsupported")
		}
		if err := validateS3UploadPlan(artifact); err != nil {
			return err
		}
		expectedFact := facts[index]
		if artifact.Artifact.Filename != expectedFact.Filename ||
			artifact.Artifact.SizeBytes != expectedFact.SizeBytes ||
			!strings.EqualFold(artifact.Artifact.SHA256, expectedFact.SHA256) {
			return fmt.Errorf("PackageMaze publish plan artifact metadata does not match local file %s", servertext.Line(expectedFact.Filename))
		}
		if artifact.Completion.Method != http.MethodPost {
			return fmt.Errorf("PackageMaze publish plan completion method is unsupported")
		}
		if err := validateCompletionPlanURL(config, response, artifact); err != nil {
			return err
		}
	}
	return nil
}

func validPlanIdentifier(value string) bool {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" || trimmed != value || trimmed == "." || trimmed == ".." {
		return false
	}
	for _, r := range trimmed {
		if r <= 0x20 || r >= 0x7f || r == '/' || r == '\\' {
			return false
		}
	}
	return true
}

func expectedControlRoutePrefix(feed string, collection string) (string, error) {
	org, feedName, ok := mazeendpoint.SplitFeedSlug(feed)
	if !ok {
		return "", fmt.Errorf("--feed must be in org/feed form")
	}
	return "/" + url.PathEscape(org) + "/" + url.PathEscape(feedName) + "/-/packagemaze/v1/" + collection + "/", nil
}

func validateStatusPlanURL(config ResolvedConfig, response CreatePublishSessionResponse) error {
	if err := validatePackageMazePlanURL("status", config, response.Plan.Wait.URL, "publish-sessions", ""); err != nil {
		return err
	}
	prefix, err := expectedControlRoutePrefix(config.Feed, "publish-sessions")
	if err != nil {
		return err
	}
	parsed, _ := url.Parse(response.Plan.Wait.URL)
	expected := prefix + url.PathEscape(response.PublishSession.ID)
	if parsed.EscapedPath() != expected {
		return fmt.Errorf("PackageMaze publish plan status URL is outside the expected PackageMaze control route")
	}
	return nil
}

func validateCompletionPlanURL(config ResolvedConfig, response CreatePublishSessionResponse, artifact PlannedArtifact) error {
	if !validPlanIdentifier(artifact.PublicationAttemptID) || strings.TrimSpace(artifact.Upload.UploadID) == "" {
		return fmt.Errorf("PackageMaze prepared upload plan is incomplete")
	}
	if err := validatePackageMazePlanURL("completion", config, artifact.Completion.URL, "publish-sessions", "/complete"); err != nil {
		return err
	}
	prefix, err := expectedControlRoutePrefix(config.Feed, "publish-sessions")
	if err != nil {
		return err
	}
	parsed, _ := url.Parse(artifact.Completion.URL)
	expected := prefix + url.PathEscape(response.PublishSession.ID) + "/artifacts/" + url.PathEscape(artifact.PublicationAttemptID) + "/complete"
	if parsed.EscapedPath() != expected {
		return fmt.Errorf("PackageMaze publish plan completion URL does not match the returned Plan")
	}
	return nil
}

func containsString(values []string, expected string) bool {
	for _, value := range values {
		if value == expected {
			return true
		}
	}
	return false
}

func validateCleanPlanPath(label string, parsed *url.URL) error {
	if parsed.User != nil || parsed.Fragment != "" || parsed.RawQuery != "" {
		return fmt.Errorf("PackageMaze publish plan %s URL is outside the expected PackageMaze control route", label)
	}
	escaped := parsed.EscapedPath()
	if escaped == "" || !strings.HasPrefix(escaped, "/") {
		return fmt.Errorf("PackageMaze publish plan %s URL is outside the expected PackageMaze control route", label)
	}
	lower := strings.ToLower(escaped)
	if strings.Contains(lower, "%2e") || strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") || strings.Contains(escaped, `\`) {
		return fmt.Errorf("PackageMaze publish plan %s URL is outside the expected PackageMaze control route", label)
	}
	for _, segment := range strings.Split(escaped[1:], "/") {
		if segment == "" || segment == "." || segment == ".." {
			return fmt.Errorf("PackageMaze publish plan %s URL is outside the expected PackageMaze control route", label)
		}
	}
	if path.Clean(escaped) != escaped {
		return fmt.Errorf("PackageMaze publish plan %s URL is outside the expected PackageMaze control route", label)
	}
	return nil
}

func validatePackageMazePlanURL(label string, config ResolvedConfig, value string, collection string, suffix string) error {
	if strings.TrimSpace(value) == "" {
		return fmt.Errorf("PackageMaze publish plan %s URL is missing", label)
	}
	if err := mazeendpoint.ValidateURL("publish-plan-"+label+"-url", value, config.AllowInsecureLocalhost); err != nil {
		return err
	}
	base, err := url.Parse(config.PackageClientURL)
	if err != nil {
		return fmt.Errorf("PackageMaze package client URL is invalid")
	}
	parsed, err := url.Parse(value)
	if err != nil {
		return fmt.Errorf("PackageMaze publish plan %s URL is invalid", label)
	}
	if !sameOrigin(base, parsed) {
		return fmt.Errorf("PackageMaze publish plan %s URL must stay on the configured PackageMaze origin", label)
	}
	if err := validateCleanPlanPath(label, parsed); err != nil {
		return err
	}
	expectedPrefix, err := expectedControlRoutePrefix(config.Feed, collection)
	if err != nil {
		return err
	}
	if !strings.HasPrefix(parsed.EscapedPath(), expectedPrefix) || !strings.HasSuffix(parsed.EscapedPath(), suffix) {
		return fmt.Errorf("PackageMaze publish plan %s URL is outside the expected PackageMaze control route", label)
	}
	return nil
}

func validateS3UploadPlan(artifact PlannedArtifact) error {
	if err := validateS3Endpoint(artifact.Upload.Target.Endpoint); err != nil {
		return err
	}
	if strings.TrimSpace(artifact.Upload.Target.Bucket) == "" {
		return fmt.Errorf("PackageMaze publish plan upload destination is incomplete")
	}
	if strings.TrimSpace(artifact.Upload.Target.ObjectKey) == "" {
		return fmt.Errorf("PackageMaze publish plan upload destination is incomplete")
	}
	credentials := artifact.Upload.Target.Credentials
	if strings.TrimSpace(credentials.AccessKeyID) == "" ||
		strings.TrimSpace(credentials.SecretAccessKey) == "" ||
		strings.TrimSpace(credentials.SessionToken) == "" {
		return fmt.Errorf("PackageMaze publish plan upload authorization is incomplete")
	}
	partSize := artifact.Upload.PartSizeBytes
	if partSize < minMultipartPartSizeBytes || partSize > maxMultipartPartSizeBytes {
		return fmt.Errorf("PackageMaze publish plan part size is unsupported")
	}
	if artifact.Artifact.SizeBytes < 0 {
		return fmt.Errorf("PackageMaze publish plan artifact size is invalid")
	}
	if artifact.Artifact.SizeBytes > 0 {
		partCount := (artifact.Artifact.SizeBytes-1)/partSize + 1
		if partCount > maxMultipartParts {
			return fmt.Errorf("PackageMaze publish plan requires too many transfer parts")
		}
	}
	return nil
}

func validateS3Endpoint(value string) error {
	parsed, err := url.Parse(strings.TrimSpace(value))
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
		return fmt.Errorf("PackageMaze publish plan upload destination must be an HTTPS URL")
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || strings.Trim(parsed.Path, "/") != "" {
		return fmt.Errorf("PackageMaze publish plan upload destination is invalid")
	}
	host := strings.ToLower(parsed.Hostname())
	if !strings.HasSuffix(host, ".r2.cloudflarestorage.com") {
		return fmt.Errorf("PackageMaze publish plan upload destination is unsupported")
	}
	return nil
}

func sessionArtifactStatuses(artifacts []PlannedArtifact) []ArtifactStatus {
	statuses := make([]ArtifactStatus, 0, len(artifacts))
	for _, artifact := range artifacts {
		status := ArtifactStatus{Artifact: artifact.Artifact, State: "uploaded"}
		status.Package.Name = artifact.Package.Name
		status.Package.Version = artifact.Package.Version
		status.UploadSession.ID = artifact.Upload.UploadSessionID
		status.UploadSession.State = "uploaded"
		statuses = append(statuses, status)
	}
	return statuses
}

func resultFromStatus(status PublishSessionStatusResponse, create CreatePublishSessionResponse) Result {
	result := Result{
		ArtifactProtocol: create.PublishSession.ArtifactProtocol,
		PublishApproval:  status.PublishSession.PublishApproval,
		PublishSessionID: firstNonEmpty(status.PublishSession.ID, create.PublishSession.ID),
		Resumed:          create.PublishSession.Resumed,
		State:            firstNonEmpty(status.PublishSession.State, create.PublishSession.State),
	}
	for _, artifact := range status.Artifacts {
		item := ArtifactResult{
			Filename:        artifact.Artifact.Filename,
			PackageName:     artifact.Package.Name,
			PackageVersion:  artifact.Package.Version,
			PublishApproval: artifact.PublishApproval,
			State:           artifact.State,
		}
		if artifact.Error != nil {
			item.DiagnosticCode = artifact.Error.Code
		}
		result.Artifacts = append(result.Artifacts, item)
	}
	return result
}

func publishStatusError(status PublishSessionStatusResponse) error {
	var messages []string
	for _, artifact := range status.Artifacts {
		if artifact.Error != nil {
			messages = append(messages, fmt.Sprintf("%s: %s", servertext.Line(artifact.Artifact.Filename), servertext.Line(artifact.Error.Message)))
		}
	}
	if len(messages) == 0 {
		return fmt.Errorf("PackageMaze publish failed")
	}
	return errors.New(strings.Join(messages, "; "))
}

func publishHints(config ResolvedConfig) map[string]string {
	hints := map[string]string{}
	if strings.TrimSpace(config.PackageHint) != "" {
		hints["package_name"] = strings.TrimSpace(config.PackageHint)
	}
	if strings.TrimSpace(config.VersionHint) != "" {
		hints["package_version"] = strings.TrimSpace(config.VersionHint)
	}
	if len(hints) == 0 {
		return nil
	}
	return hints
}

func acquireToken(config Config, deps Dependencies) (string, error) {
	if config.TokenFile != "" {
		content, err := os.ReadFile(config.TokenFile)
		if err != nil {
			return "", fmt.Errorf("read PackageMaze Token file: %w", err)
		}
		return cleanToken(string(content), "PackageMaze Token file")
	}
	if config.StdinToken {
		content, err := io.ReadAll(deps.Stdin)
		if err != nil {
			return "", fmt.Errorf("read PackageMaze Token from stdin: %w", err)
		}
		return cleanToken(string(content), "stdin")
	}
	env := deps.Env
	if env == nil {
		env = ci.DefaultLookupEnv
	}
	organization, _, _ := mazeendpoint.SplitFeedSlug(config.Feed)
	source, err := tokensource.Resolve(tokensource.Lookup{
		ConfigDir:        deps.ConfigDir,
		Env:              env,
		Now:              func() time.Time { return dependencyNow(deps) },
		PackageClientURL: config.PackageClientURL,
		Profile:          config.Profile,
		SecretStore:      deps.SecretStore,
		TokenEnv:         config.TokenEnv,
	}, organization)
	if errors.Is(err, tokensource.ErrNotFound) {
		return "", fmt.Errorf("PackageMaze Token was not found. Set %s, run maze auth login --org %s, use --token-file, or use --token-stdin", config.TokenEnv, organization)
	}
	if err != nil {
		return "", err
	}
	if len(source.Problems) > 0 {
		return "", fmt.Errorf("maze publish will not use the saved profile: %w", source.Problems[0])
	}
	return cleanToken(source.Token, source.Label())
}

func cleanToken(value string, source string) (string, error) {
	token := strings.TrimSpace(value)
	if token == "" {
		return "", fmt.Errorf("%s did not contain a PackageMaze Token", source)
	}
	if strings.ContainsAny(token, "\r\n") {
		return "", fmt.Errorf("%s contained multiple lines; expected one PackageMaze Token", source)
	}
	return token, nil
}

func parseFormat(value string) (Format, error) {
	normalized := Format(strings.ToLower(strings.TrimSpace(value)))
	switch normalized {
	case "", FormatText:
		return FormatText, nil
	case FormatJSON:
		return FormatJSON, nil
	default:
		return "", fmt.Errorf("format must be text or json")
	}
}

func envValue(env ci.LookupEnv, key string) string {
	if value, ok := env(key); ok {
		return strings.TrimSpace(value)
	}
	return ""
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

type HTTPClient struct {
	allowInsecureLocalhost bool
	baseURL                string
	httpClient             *http.Client
	pace                   pacer
}

func NewClient(baseURL string, allowInsecureLocalhost bool, httpClient *http.Client) *HTTPClient {
	var cloned http.Client
	if httpClient != nil {
		cloned = *httpClient
	} else {
		cloned.Timeout = defaultHTTPTimeout
	}
	cloned.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &HTTPClient{
		allowInsecureLocalhost: allowInsecureLocalhost,
		baseURL:                strings.TrimRight(baseURL, "/"),
		httpClient:             &cloned,
		pace:                   newPacer(Dependencies{}, io.Discard),
	}
}

type publishTransportError struct {
	message   string
	retryable bool
}

func (e *publishTransportError) Error() string {
	return fmt.Sprintf("PackageMaze publish request failed: %s", e.message)
}

func (c *HTTPClient) CreateSession(ctx context.Context, feed string, token string, request CreatePublishSessionRequest) (CreatePublishSessionResponse, error) {
	endpoint, err := c.publishSessionEndpoint(feed)
	if err != nil {
		return CreatePublishSessionResponse{}, err
	}
	content, err := json.Marshal(request)
	if err != nil {
		return CreatePublishSessionResponse{}, fmt.Errorf("encode PackageMaze publish request: %w", err)
	}
	var response CreatePublishSessionResponse
	err = c.pace.send(ctx, "publish request", func() error {
		response = CreatePublishSessionResponse{}
		return c.doJSONBytes(ctx, http.MethodPost, endpoint, token, content, &response, http.StatusOK, http.StatusCreated)
	})
	if err != nil {
		return CreatePublishSessionResponse{}, err
	}
	return response, nil
}

func retryablePackageMazeRequestError(ctx context.Context, err error) bool {
	if ctx.Err() != nil {
		return false
	}
	var malformed *MalformedResponseError
	if errors.As(err, &malformed) {
		return true
	}
	var status *StatusError
	if errors.As(err, &status) {
		return status.StatusCode == http.StatusRequestTimeout ||
			status.StatusCode == http.StatusTooManyRequests ||
			status.StatusCode >= http.StatusInternalServerError
	}
	var transport *publishTransportError
	if errors.As(err, &transport) {
		return transport.retryable
	}
	var networkError net.Error
	return errors.As(err, &networkError)
}

func (c *HTTPClient) CompleteUpload(ctx context.Context, token string, completion CompletionInstruction, upload UploadResult) error {
	if err := mazeendpoint.ValidateURL("publish-plan-completion-url", completion.URL, c.allowInsecureLocalhost); err != nil {
		return err
	}
	if err := validateSameOriginPlanURL("completion", c.baseURL, completion.URL); err != nil {
		return err
	}
	content, err := json.Marshal(map[string]any{
		"part_count": upload.PartCount,
		"upload_id":  upload.UploadID,
	})
	if err != nil {
		return fmt.Errorf("encode PackageMaze publish request: %w", err)
	}
	return c.pace.send(ctx, "Artifact completion request", func() error {
		return c.doJSONBytes(ctx, http.MethodPost, completion.URL, token, content, nil, http.StatusAccepted)
	})
}

func (c *HTTPClient) GetStatus(ctx context.Context, token string, statusURL string) (PublishSessionStatusResponse, error) {
	if err := mazeendpoint.ValidateURL("publish-plan-status-url", statusURL, c.allowInsecureLocalhost); err != nil {
		return PublishSessionStatusResponse{}, err
	}
	if err := validateSameOriginPlanURL("status", c.baseURL, statusURL); err != nil {
		return PublishSessionStatusResponse{}, err
	}
	var response PublishSessionStatusResponse
	if err := c.doJSON(ctx, http.MethodGet, statusURL, token, nil, &response, http.StatusOK); err != nil {
		return PublishSessionStatusResponse{}, err
	}
	return response, nil
}

func validateSameOriginPlanURL(label string, baseURL string, value string) error {
	base, err := url.Parse(baseURL)
	if err != nil {
		return fmt.Errorf("PackageMaze package client URL is invalid")
	}
	parsed, err := url.Parse(value)
	if err != nil {
		return fmt.Errorf("PackageMaze publish plan %s URL is invalid", label)
	}
	if !sameOrigin(base, parsed) {
		return fmt.Errorf("PackageMaze publish plan %s URL must stay on the configured PackageMaze origin", label)
	}
	return validateCleanPlanPath(label, parsed)
}

func sameOrigin(left *url.URL, right *url.URL) bool {
	return strings.EqualFold(left.Scheme, right.Scheme) && strings.EqualFold(left.Host, right.Host)
}

func (c *HTTPClient) publishSessionEndpoint(feed string) (string, error) {
	parts := strings.Split(feed, "/")
	if len(parts) != 2 {
		return "", fmt.Errorf("--feed must be in org/feed form")
	}
	endpoint := c.baseURL + "/" + url.PathEscape(parts[0]) + "/" + url.PathEscape(parts[1]) + "/-/packagemaze/v1/publish-sessions"
	if err := mazeendpoint.ValidateURL("package-client-url", endpoint, c.allowInsecureLocalhost); err != nil {
		return "", err
	}
	return endpoint, nil
}

func (c *HTTPClient) doJSON(ctx context.Context, method string, endpoint string, token string, body any, out any, expectedStatuses ...int) error {
	var content []byte
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("encode PackageMaze publish request: %w", err)
		}
		content = encoded
	}
	return c.doJSONBytes(ctx, method, endpoint, token, content, out, expectedStatuses...)
}

func (c *HTTPClient) doJSONBytes(ctx context.Context, method string, endpoint string, token string, content []byte, out any, expectedStatuses ...int) error {
	var reader io.Reader
	if content != nil {
		reader = bytes.NewReader(content)
	}
	request, err := http.NewRequestWithContext(ctx, method, endpoint, reader)
	if err != nil {
		return fmt.Errorf("build PackageMaze publish request: %w", err)
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set(version.PackageMazeClientVersionHeader, version.PackageMazeClientVersion())
	if content != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := c.httpClient.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var networkError net.Error
		retryable := errors.As(err, &networkError) && !httpretry.CertificateFailure(err)
		message := servertext.Line(err.Error(), token)
		if message == "" {
			message = "request failed"
		}
		return &publishTransportError{
			message:   message,
			retryable: retryable,
		}
	}
	defer response.Body.Close()
	if !containsStatus(expectedStatuses, response.StatusCode) {
		reason, detail := responseDetail(response.Body, token)
		return &StatusError{
			StatusCode: response.StatusCode,
			Endpoint:   servertext.Line(endpoint, token),
			Reason:     reason,
			Detail:     detail,
			RetryAfter: response.Header.Get("Retry-After"),
		}
	}
	if out == nil {
		return nil
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 4*1024*1024)).Decode(out); err != nil {
		return &MalformedResponseError{Endpoint: servertext.Line(endpoint, token), Err: err}
	}
	return nil
}

func containsStatus(values []int, expected int) bool {
	for _, value := range values {
		if value == expected {
			return true
		}
	}
	return false
}

// responseDetail returns the reason PackageMaze stated in detail (a string or
// detail.message), and the text to show: that reason, or else the body.
func responseDetail(reader io.Reader, secrets ...string) (string, string) {
	content, err := io.ReadAll(io.LimitReader(reader, 64*1024))
	if err != nil {
		return "", ""
	}
	var payload struct {
		Detail any `json:"detail"`
	}
	if err := json.Unmarshal(content, &payload); err == nil {
		switch detail := payload.Detail.(type) {
		case string:
			clean := servertext.Line(detail, secrets...)
			return clean, clean
		case map[string]any:
			if message, ok := detail["message"].(string); ok {
				clean := servertext.Line(message, secrets...)
				return clean, clean
			}
		}
	}
	return "", servertext.Line(string(content), secrets...)
}
