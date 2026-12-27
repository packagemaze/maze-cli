package publish

import (
	"archive/zip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/packagemaze/maze-cli/internal/nugetxml"
	"github.com/packagemaze/maze-cli/internal/servertext"
)

const (
	nugetPackageExtension = ".nupkg"
	nugetSymbolExtension  = ".snupkg"
	maxNuGetPackageBytes  = 1 << 30
	maxNuspecBytes        = 1 << 20

	stateError      = "error"
	stateNotStarted = "not_started"
	stateReady      = "ready"
	stateUnknown    = "unknown"
)

var nugetFilename = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._+-]*\.nupkg$`)

func hasExtension(path string, extension string) bool {
	return strings.EqualFold(filepath.Ext(path), extension)
}

// selectNuGetPackages returns the .nupkg files to publish, or nil when the
// command names no .NET package. dotnet pack puts a symbol package next to each
// package, so a pattern often matches both; PackageMaze takes no symbol
// packages.
func selectNuGetPackages(paths []string, reporter io.Writer) ([]string, error) {
	var packages, symbols []string
	for _, path := range paths {
		switch {
		case hasExtension(path, nugetPackageExtension):
			packages = append(packages, path)
		case hasExtension(path, nugetSymbolExtension):
			symbols = append(symbols, path)
		}
	}
	switch {
	case len(packages) == 0 && len(symbols) == 0:
		return nil, nil
	case len(packages) == 0:
		return nil, fmt.Errorf("PackageMaze does not take symbol packages (%s), and the command names no %s file", servertext.Line(filepath.Base(symbols[0])), nugetPackageExtension)
	case len(packages)+len(symbols) != len(paths):
		return nil, fmt.Errorf("%s files cannot be published together with other files; a Feed serves one Artifact Protocol", nugetPackageExtension)
	}
	for _, path := range symbols {
		if _, err := fmt.Fprintf(reporter, "Skipping %s: PackageMaze does not take symbol packages\n", servertext.Line(filepath.Base(path))); err != nil {
			return nil, err
		}
	}
	return packages, nil
}

// nugetFacts checks every package before the first one is sent, so a mistake in
// the last file cannot leave the others already published.
func nugetFacts(paths []string) ([]ArtifactFact, error) {
	type identity struct{ id, version string }
	identities := make([]identity, 0, len(paths))
	seen := map[string]string{}
	for _, path := range paths {
		name := servertext.Line(filepath.Base(path))
		if !nugetFilename.MatchString(filepath.Base(path)) {
			return nil, fmt.Errorf("%s: a .NET package file name must end in %s, start with a letter, a digit, or _, and have only letters, digits, and . _ + - in it", name, nugetPackageExtension)
		}
		id, version, err := readNuGetIdentity(path)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		key := strings.ToLower(id) + "@" + normalizedNuGetVersion(version)
		if other, duplicate := seen[key]; duplicate {
			return nil, fmt.Errorf("%s and %s are both %s %s; publish one of them", other, name, servertext.Line(id), servertext.Line(version))
		}
		seen[key] = name
		identities = append(identities, identity{id: id, version: version})
	}
	facts, err := fileFacts(paths)
	if err != nil {
		return nil, err
	}
	for index := range facts {
		facts[index].PackageName = identities[index].id
		facts[index].PackageVersion = identities[index].version
	}
	return facts, nil
}

func checkNuGetPackageSize(size int64) error {
	if size > maxNuGetPackageBytes {
		return fmt.Errorf("it has %d bytes, and PackageMaze takes .NET packages up to 1 GiB", size)
	}
	return nil
}

// readNuGetIdentity reads the ID and version as their author wrote them. The
// file name cannot tell them apart when the ID ends in a number.
func readNuGetIdentity(path string) (string, string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", "", err
	}
	if info.IsDir() {
		return "", "", errors.New("it is a directory")
	}
	if err := checkNuGetPackageSize(info.Size()); err != nil {
		return "", "", err
	}
	archive, err := zip.OpenReader(path)
	if err != nil {
		return "", "", fmt.Errorf("it is not a readable .NET package: %w", err)
	}
	defer archive.Close()
	var manifests []*zip.File
	for _, entry := range archive.File {
		if !strings.ContainsAny(entry.Name, `/\`) && hasExtension(entry.Name, ".nuspec") {
			manifests = append(manifests, entry)
		}
	}
	if len(manifests) != 1 {
		return "", "", fmt.Errorf("a .NET package has one .nuspec file at its root, and this one has %d", len(manifests))
	}
	reader, err := manifests[0].Open()
	if err != nil {
		return "", "", fmt.Errorf("its .nuspec cannot be read: %w", err)
	}
	defer reader.Close()
	content, err := io.ReadAll(io.LimitReader(reader, maxNuspecBytes+1))
	if err != nil {
		return "", "", fmt.Errorf("its .nuspec cannot be read: %w", err)
	}
	if len(content) > maxNuspecBytes {
		return "", "", errors.New("its .nuspec is larger than 1 MiB")
	}
	root, err := nugetxml.Parse(content)
	if err != nil {
		return "", "", fmt.Errorf("its .nuspec is not valid XML: %w", err)
	}
	var id, version string
	if node := root.Child("metadata").Child("id"); node != nil {
		id = strings.TrimSpace(node.Text)
	}
	if node := root.Child("metadata").Child("version"); node != nil {
		version = strings.TrimSpace(node.Text)
	}
	if id == "" || version == "" {
		return "", "", errors.New("its .nuspec does not state both an ID and a version")
	}
	return id, version, nil
}

// normalizedNuGetVersion is the form NuGet compares versions in: 1.0, 1.0.0,
// 1.0.0.0, and 1.0.0+build are one version.
func normalizedNuGetVersion(version string) string {
	version, _, _ = strings.Cut(strings.ToLower(version), "+")
	numbers, prerelease, hasPrerelease := strings.Cut(version, "-")
	parts := strings.Split(numbers, ".")
	for index, part := range parts {
		if parts[index] = strings.TrimLeft(part, "0"); parts[index] == "" {
			parts[index] = "0"
		}
	}
	for len(parts) < 3 {
		parts = append(parts, "0")
	}
	if len(parts) == 4 && parts[3] == "0" {
		parts = parts[:3]
	}
	normalized := strings.Join(parts, ".")
	if hasPrerelease {
		normalized += "-" + prerelease
	}
	return normalized
}

// SessionResult is one Publish Session of a command that needed several.
type SessionResult struct {
	Filename         string `json:"filename"`
	PublishSessionID string `json:"publish_session_id"`
	Resumed          bool   `json:"resumed,omitempty"`
	State            string `json:"state"`
}

// sessionObserver remembers how far one package got, which decides whether a
// failure leaves its result unknown.
type sessionObserver struct {
	Client
	completing bool
	session    CreatePublishSessionResponse
}

func (o *sessionObserver) CreateSession(ctx context.Context, feed string, token string, request CreatePublishSessionRequest) (CreatePublishSessionResponse, error) {
	session, err := o.Client.CreateSession(ctx, feed, token, request)
	o.session = session
	return session, err
}

func (o *sessionObserver) CompleteUpload(ctx context.Context, token string, completion CompletionInstruction, upload UploadResult) error {
	o.completing = true
	err := o.Client.CompleteUpload(ctx, token, completion, upload)
	var status *StatusError
	if errors.As(err, &status) && status.StatusCode < http.StatusInternalServerError && !retryablePackageMazeRequestError(ctx, err) {
		o.completing = false
	}
	return err
}

// publishNuGetPackages publishes one package after another, because a Publish
// Session for a .NET Feed holds one package. It stops at the first failure.
func publishNuGetPackages(ctx context.Context, run sessionRun, paths []string, facts []ArtifactFact) (Result, error) {
	if len(paths) == 1 {
		return run.publish(ctx, run.client, paths, facts)
	}
	total := Result{State: stateReady}
	report := func(index int, outcome string) {
		_, _ = fmt.Fprintf(run.reporter, "%d of %d: %s %s\n", index+1, len(facts), servertext.Line(facts[index].Filename), outcome)
	}
	for index := range paths {
		observer := &sessionObserver{Client: run.client}
		var result Result
		err := run.tokenStillValid()
		if err == nil {
			result, err = run.publish(ctx, observer, paths[index:index+1], facts[index:index+1])
		}
		artifact := ArtifactResult{Filename: facts[index].Filename, PackageName: facts[index].PackageName, PackageVersion: facts[index].PackageVersion, State: result.State}
		if len(result.Artifacts) == 1 {
			artifact = result.Artifacts[0]
		}
		if err != nil && result.State == "" {
			artifact.State = stateError
			if observer.completing {
				artifact.State = stateUnknown
			}
			result.State = artifact.State
		}
		total.Artifacts = append(total.Artifacts, artifact)
		if session := observer.session.PublishSession; session.ID != "" {
			total.ArtifactProtocol = firstNonEmpty(session.ArtifactProtocol, total.ArtifactProtocol)
			total.PublishSessionID = session.ID
			total.Resumed = total.Resumed || session.Resumed
			total.PublishSessions = append(total.PublishSessions, SessionResult{Filename: facts[index].Filename, PublishSessionID: session.ID, Resumed: session.Resumed, State: result.State})
		}
		if err == nil {
			report(index, nugetOutcome(result))
			if result.State != stateReady {
				total.State = result.State
			}
			continue
		}
		total.State = stateError
		if artifact.State == stateUnknown {
			total.State = stateUnknown
			report(index, "has an unknown result")
		} else {
			report(index, "failed")
		}
		for rest := index + 1; rest < len(facts); rest++ {
			report(rest, "not started")
			total.Artifacts = append(total.Artifacts, ArtifactResult{Filename: facts[rest].Filename, PackageName: facts[rest].PackageName, PackageVersion: facts[rest].PackageVersion, State: stateNotStarted})
		}
		var status *StatusError
		if index > 0 && errors.As(err, &status) && status.StatusCode == http.StatusUnauthorized {
			err = fmt.Errorf("the Token worked for the package before this one and is refused now, so it has probably expired; get a new Token: %w", err)
		}
		hint := "When the cause is fixed, run the same command again"
		if artifact.State == stateUnknown {
			hint = "Run the same command again to learn the result"
		}
		return total, fmt.Errorf("%s: %w\n%s: a package that already arrived is not published twice", servertext.Line(facts[index].Filename), err, hint)
	}
	return total, nil
}

func nugetOutcome(result Result) string {
	awaiting := func(approval *PublishApproval) bool {
		return approval != nil && approval.State == PublishApprovalAwaiting
	}
	switch {
	case awaiting(result.PublishApproval) || slices.ContainsFunc(result.Artifacts, func(artifact ArtifactResult) bool { return awaiting(artifact.PublishApproval) }):
		return "waits for approval"
	case result.State == stateReady:
		return "published"
	default:
		return "sent, state " + servertext.Line(result.State)
	}
}
