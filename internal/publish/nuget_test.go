package publish

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/packagemaze/maze-cli/internal/login"
)

func nuspec(id string, version string) string {
	return `<?xml version="1.0" encoding="utf-8"?><package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd"><metadata><id>` + id + `</id><version>` + version + `</version></metadata></package>`
}

func writeZip(t *testing.T, dir string, name string, entries map[string]string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	archive := zip.NewWriter(file)
	for entry, content := range entries {
		writer, err := archive.Create(entry)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func writeNuGetPackage(t *testing.T, dir string, id string, version string) string {
	t.Helper()
	return writeZip(t, dir, id+"."+version+".nupkg", map[string]string{id + ".nuspec": nuspec(id, version), "lib/net8.0/" + id + ".dll": "code"})
}

// nugetServer plans one session per request, as a .NET Feed does. Each hook can
// fail the package it is given.
type nugetServer struct {
	t         *testing.T
	create    func(filename string) error
	complete  func(filename string) error
	status    func(filename string, status *PublishSessionStatusResponse) error
	requests  []CreatePublishSessionRequest
	completed []string
}

func (s *nugetServer) filename() string {
	return s.requests[len(s.requests)-1].Artifacts[0].Filename
}

func (s *nugetServer) CreateSession(_ context.Context, _ string, _ string, request CreatePublishSessionRequest) (CreatePublishSessionResponse, error) {
	s.requests = append(s.requests, request)
	if s.create != nil {
		if err := s.create(s.filename()); err != nil {
			return CreatePublishSessionResponse{}, err
		}
	}
	return createResponseForFacts(s.t, fmt.Sprintf("session_%d", len(s.requests)), request.Artifacts), nil
}

func (s *nugetServer) CompleteUpload(context.Context, string, CompletionInstruction, UploadResult) error {
	s.completed = append(s.completed, s.filename())
	if s.complete != nil {
		return s.complete(s.filename())
	}
	return nil
}

func (s *nugetServer) GetStatus(context.Context, string, string) (PublishSessionStatusResponse, error) {
	id := fmt.Sprintf("session_%d", len(s.requests))
	status := statusResponse(id, "ready", createResponseForFacts(s.t, id, s.requests[len(s.requests)-1].Artifacts).Plan.Artifacts)
	if s.status != nil {
		if err := s.status(s.filename(), &status); err != nil {
			return PublishSessionStatusResponse{}, err
		}
	}
	return status, nil
}

func runNuGetPublish(t *testing.T, server *nugetServer, config Config, paths ...string) (Result, string, error) {
	t.Helper()
	server.t = t
	config.Feed, config.Wait = "your-org/npm", true
	var stderr bytes.Buffer
	result, _, err := Run(context.Background(), config, paths, Dependencies{
		Client:   server,
		Env:      mapLookup(map[string]string{DefaultTokenEnv: "pm_publish_token"}),
		Sleep:    func(context.Context, time.Duration) error { return nil },
		Uploader: &fakeUploader{result: UploadResult{PartCount: 1, UploadID: "upload"}},
	}, &stderr)
	return result, stderr.String(), err
}

func artifactStates(result Result) []string {
	var states []string
	for _, artifact := range result.Artifacts {
		states = append(states, artifact.Filename+" "+artifact.State)
	}
	return states
}

func TestPublishSendsTheNuspecIdentityOfOneNuGetPackage(t *testing.T) {
	path := writeZip(t, t.TempDir(), "Contoso.2.1.0.0.nupkg", map[string]string{"Contoso.2.nuspec": "\xEF\xBB\xBF" + nuspec(" Contoso.2 ", "1.0.0.0"), "content/other.nuspec": "x"})
	server := &nugetServer{}
	result, _, err := runNuGetPublish(t, server, Config{}, path)
	if err != nil {
		t.Fatal(err)
	}
	fact := server.requests[0].Artifacts[0]
	if fact.PackageName != "Contoso.2" || fact.PackageVersion != "1.0.0.0" || fact.ContentType != "application/octet-stream" || fact.Filename != "Contoso.2.1.0.0.nupkg" {
		t.Fatalf("fact = %#v", fact)
	}
	if result.PublishSessions != nil || result.PublishSessionID != "session_1" || result.State != "ready" {
		t.Fatalf("result = %#v", result)
	}
	content, err := json.Marshal(ArtifactFact{Filename: "a.tgz"})
	if err != nil || strings.Contains(string(content), "package_") {
		t.Fatalf("other protocols' facts changed: %s, %v", content, err)
	}
}

func TestPublishSendsSeveralNuGetPackagesInOrder(t *testing.T) {
	dir := t.TempDir()
	paths := []string{writeNuGetPackage(t, dir, "Beta", "1.0.0"), writeNuGetPackage(t, dir, "Alpha", "2.0.0-rc.1")}
	symbols := writeZip(t, dir, "Beta.1.0.0.snupkg", nil)
	server := &nugetServer{}
	result, stderr, err := runNuGetPublish(t, server, Config{}, paths[0], symbols, paths[1])
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"Beta.1.0.0.nupkg ready", "Alpha.2.0.0-rc.1.nupkg ready"}; !slices.Equal(artifactStates(result), want) {
		t.Fatalf("artifacts = %v", artifactStates(result))
	}
	if len(server.requests) != 2 || len(server.requests[0].Artifacts) != 1 || server.requests[0].PublicationRequestID == server.requests[1].PublicationRequestID {
		t.Fatalf("requests = %#v", server.requests)
	}
	if want := []SessionResult{{Filename: "Beta.1.0.0.nupkg", PublishSessionID: "session_1", State: "ready"}, {Filename: "Alpha.2.0.0-rc.1.nupkg", PublishSessionID: "session_2", State: "ready"}}; !reflect.DeepEqual(result.PublishSessions, want) || result.State != "ready" || result.PublishSessionID != "session_2" {
		t.Fatalf("result = %#v", result)
	}
	for _, want := range []string{"Skipping Beta.1.0.0.snupkg: PackageMaze does not take symbol packages\n", "1 of 2: Beta.1.0.0.nupkg published\n", "2 of 2: Alpha.2.0.0-rc.1.nupkg published\n"} {
		if !strings.Contains(stderr, want) {
			t.Fatalf("stderr = %q, want %q in it", stderr, want)
		}
	}
	var text bytes.Buffer
	if err := Write(result, FormatText, &text); err != nil || !strings.HasPrefix(text.String(), "Publish Session session_1 ready\nPublish Session session_2 ready\nBeta.1.0.0.nupkg ready") {
		t.Fatalf("text = %q, err = %v", text.String(), err)
	}
}

func TestPublishStopsAtTheFirstNuGetPackageThatFails(t *testing.T) {
	const failing = "Beta.1.0.0.nupkg"
	only := func(err error) func(string) error {
		return func(filename string) error {
			if filename == failing {
				return err
			}
			return nil
		}
	}
	for _, test := range []struct {
		name     string
		server   *nugetServer
		state    string
		total    string
		sessions int
		line     string
		want     string
	}{
		{"refused before the upload", &nugetServer{create: only(&StatusError{StatusCode: http.StatusConflict, Detail: "Version is taken."})}, "error", "error", 1, "failed", "Version is taken."},
		{"Token refused", &nugetServer{create: only(&StatusError{StatusCode: http.StatusUnauthorized})}, "error", "error", 1, "failed", "has probably expired; get a new Token"},
		{"completion refused", &nugetServer{complete: only(&StatusError{StatusCode: http.StatusBadRequest})}, "error", "error", 2, "failed", "HTTP 400"},
		{"completion unanswered", &nugetServer{complete: only(&StatusError{StatusCode: http.StatusBadGateway})}, "unknown", "unknown", 2, "has an unknown result", "HTTP 502"},
		{"status refused", &nugetServer{status: func(filename string, _ *PublishSessionStatusResponse) error {
			return only(&StatusError{StatusCode: http.StatusUnauthorized})(filename)
		}}, "unknown", "unknown", 2, "has an unknown result", "get a new Token"},
		{"PackageMaze reports an error", &nugetServer{status: func(filename string, status *PublishSessionStatusResponse) error {
			if filename == failing {
				status.PublishSession.State = "error"
				status.Artifacts[0].State = "error"
				status.Artifacts[0].Error = &Diagnostic{Code: "package_version_already_published", Message: "Other content is published."}
			}
			return nil
		}}, "error", "error", 2, "failed", "Other content is published."},
		{"Run rejected", &nugetServer{status: func(filename string, status *PublishSessionStatusResponse) error {
			if filename == failing {
				status.Artifacts[0].PublishApproval = &PublishApproval{State: PublishApprovalRejected}
			}
			return nil
		}}, "ready", "error", 2, "failed", "rejected its Run"},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			result, stderr, err := runNuGetPublish(t, test.server, Config{}, writeNuGetPackage(t, dir, "Alpha", "1.0.0"), writeNuGetPackage(t, dir, "Beta", "1.0.0"), writeNuGetPackage(t, dir, "Gamma", "1.0.0"))
			if err == nil || !strings.HasPrefix(err.Error(), failing+": ") || !strings.Contains(err.Error(), test.want) || !strings.HasSuffix(err.Error(), "a package that already arrived is not published twice") {
				t.Fatalf("err = %v", err)
			}
			hint := "\nWhen the cause is fixed, run the same command again: "
			if test.state == "unknown" {
				hint = "\nRun the same command again to learn the result: "
			}
			if !strings.Contains(err.Error(), hint) {
				t.Fatalf("err = %v, want the hint %q", err, hint)
			}
			if want := []string{"Alpha.1.0.0.nupkg ready", failing + " " + test.state, "Gamma.1.0.0.nupkg not_started"}; !slices.Equal(artifactStates(result), want) {
				t.Fatalf("artifacts = %v, want %v", artifactStates(result), want)
			}
			if result.State != test.total || len(result.PublishSessions) != test.sessions || len(test.server.requests) != 2 {
				t.Fatalf("result = %#v, requests = %d", result, len(test.server.requests))
			}
			if want := "1 of 3: Alpha.1.0.0.nupkg published\n"; !strings.Contains(stderr, want) {
				t.Fatalf("stderr = %q", stderr)
			}
			if want := "2 of 3: " + failing + " " + test.line + "\n3 of 3: Gamma.1.0.0.nupkg not started\n"; !strings.HasSuffix(stderr, want) {
				t.Fatalf("stderr = %q, want it to end with %q", stderr, want)
			}
		})
	}
}

func TestPublishStopsWhenASavedTokenExpiresBetweenNuGetPackages(t *testing.T) {
	dir := t.TempDir()
	profile := publishProfile("your-org")
	now := time.Date(2030, time.January, 2, 3, 0, 0, 0, time.UTC)
	profile.ExpiresAt = now.Add(15 * time.Minute).Format(time.RFC3339)
	deps := profileDeps(t, map[string]string{}, map[string]login.Profile{"work": profile})
	deps.Now = func() time.Time { return now }
	server := &nugetServer{t: t, complete: func(string) error {
		now = now.Add(16 * time.Minute)
		return nil
	}}
	deps.Client = server
	deps.Uploader = &fakeUploader{result: UploadResult{PartCount: 1, UploadID: "upload"}}
	result, _, err := Run(context.Background(), Config{Feed: "your-org/npm"}, []string{writeNuGetPackage(t, dir, "Alpha", "1.0.0"), writeNuGetPackage(t, dir, "Beta", "1.0.0")}, deps, nil)
	if err == nil || !strings.Contains(err.Error(), "expired") || !strings.Contains(err.Error(), "maze auth login") {
		t.Fatalf("err = %v", err)
	}
	if len(server.requests) != 1 || len(result.Artifacts) != 2 || result.Artifacts[1].State != "error" {
		t.Fatalf("requests = %d, result = %#v", len(server.requests), result)
	}
}

func TestPublishSaysWhenANuGetPackageWaitsForApproval(t *testing.T) {
	dir := t.TempDir()
	server := &nugetServer{status: func(_ string, status *PublishSessionStatusResponse) error {
		status.Artifacts[0].PublishApproval = &PublishApproval{State: PublishApprovalAwaiting}
		return nil
	}}
	_, stderr, err := runNuGetPublish(t, server, Config{}, writeNuGetPackage(t, dir, "Alpha", "1.0.0"), writeNuGetPackage(t, dir, "Beta", "1.0.0"))
	if err != nil || !strings.Contains(stderr, "2 of 2: Beta.1.0.0.nupkg waits for approval\n") {
		t.Fatalf("err = %v, stderr = %q", err, stderr)
	}
}

func TestPublishChecksEveryNuGetPackageBeforeSendingOne(t *testing.T) {
	dir := t.TempDir()
	good := writeNuGetPackage(t, dir, "Alpha", "1.0.0")
	other := t.TempDir()
	broken := filepath.Join(dir, "Broken.1.0.0.nupkg")
	if err := os.WriteFile(broken, []byte("not a zip"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name   string
		config Config
		paths  []string
		want   string
	}{
		{"broken archive", Config{}, []string{good, broken}, "Broken.1.0.0.nupkg: it is not a readable .NET package"},
		{"no manifest", Config{}, []string{good, writeZip(t, dir, "None.1.0.0.nupkg", map[string]string{"lib/a.dll": "x"})}, "has 0"},
		{"two manifests", Config{}, []string{good, writeZip(t, dir, "Two.1.0.0.nupkg", map[string]string{"a.nuspec": nuspec("A", "1.0.0"), "b.nuspec": nuspec("B", "1.0.0")})}, "has 2"},
		{"manifest is no XML", Config{}, []string{good, writeZip(t, dir, "Bad.1.0.0.nupkg", map[string]string{"a.nuspec": "<package>"})}, "not valid XML"},
		{"no version", Config{}, []string{good, writeZip(t, dir, "Half.1.0.0.nupkg", map[string]string{"a.nuspec": nuspec("Half", " ")})}, "both an ID and a version"},
		{"same version twice", Config{}, []string{good, writeZip(t, other, "alpha.1.0.nupkg", map[string]string{"alpha.nuspec": nuspec("alpha", "1.0+build")})}, "Alpha.1.0.0.nupkg and alpha.1.0.nupkg are both alpha 1.0+build"},
		{"file name", Config{}, []string{good, writeZip(t, dir, "My Package.nupkg", map[string]string{"a.nuspec": nuspec("My", "1.0.0")})}, "file name must end in .nupkg"},
		{"missing file", Config{}, []string{good, filepath.Join(dir, "Missing.1.0.0.nupkg")}, "Missing.1.0.0.nupkg"},
		{"only symbols", Config{}, []string{filepath.Join(dir, "Alpha.1.0.0.snupkg")}, "does not take symbol packages"},
		{"other files", Config{}, []string{good, filepath.Join(dir, "package-1.0.0.tgz")}, "cannot be published together with other files"},
		{"hints for several", Config{PackageHint: "Alpha"}, []string{good, writeNuGetPackage(t, dir, "Beta", "1.0.0")}, "describe one package, and the command names 2"},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := &nugetServer{}
			_, _, err := runNuGetPublish(t, server, test.config, test.paths...)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("err = %v, want %q", err, test.want)
			}
			if len(server.requests) != 0 {
				t.Fatalf("requests = %d, want none", len(server.requests))
			}
		})
	}
}

func TestNuGetPackagesCanHaveUpToOneGiB(t *testing.T) {
	const gib = 1024 * 1024 * 1024
	if err := checkNuGetPackageSize(gib); err != nil {
		t.Fatalf("1 GiB: %v", err)
	}
	if err := checkNuGetPackageSize(gib + 1); err == nil || !strings.Contains(err.Error(), "up to 1 GiB") {
		t.Fatalf("1 GiB and a byte: %v", err)
	}
}

func TestNormalizedNuGetVersion(t *testing.T) {
	for version, want := range map[string]string{
		"1": "1.0.0", "1.0": "1.0.0", "1.0.0.0": "1.0.0", "1.0.0.4": "1.0.0.4", "01.002.3": "1.2.3",
		"1.0.0-RC.1+sha.5": "1.0.0-rc.1", "1.0-a-b": "1.0.0-a-b", "1.0.0+a-b": "1.0.0",
	} {
		if got := normalizedNuGetVersion(version); got != want {
			t.Errorf("%s = %s, want %s", version, got, want)
		}
	}
}
