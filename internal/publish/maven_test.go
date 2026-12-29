package publish

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func mavenPOM(group string, artifact string, version string) string {
	return `<project xmlns="http://maven.apache.org/POM/4.0.0"><groupId>` + group + `</groupId><artifactId>` + artifact + `</artifactId><version>` + version + `</version></project>`
}

func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, content := range files {
		location := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(location), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(location, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// addRelease writes a release of the given number of files, its POM included.
func addRelease(files map[string]string, group string, artifact string, version string, count int) {
	folder := strings.ReplaceAll(group, ".", "/") + "/" + artifact + "/" + version + "/" + artifact + "-" + version
	files[folder+".pom"] = mavenPOM(group, artifact, version)
	for index := 1; index < count; index++ {
		files[fmt.Sprintf("%s-part%02d.jar", folder, index)] = "jar"
	}
}

// mavenServer plans sessions of many files, which createResponseForFacts names
// only up to 26.
type mavenServer struct {
	t        *testing.T
	requests []CreatePublishSessionRequest
	ids      []string
	create   func(session int) error
	complete func(filename string) error
	status   func(session int, status *PublishSessionStatusResponse) error
	names    map[string]string
}

func (s *mavenServer) CreateSession(_ context.Context, _ string, _ string, request CreatePublishSessionRequest) (CreatePublishSessionResponse, error) {
	s.requests = append(s.requests, request)
	s.ids = append(s.ids, request.PublicationRequestID)
	if s.create != nil {
		if err := s.create(len(s.requests)); err != nil {
			return CreatePublishSessionResponse{}, err
		}
	}
	if s.names == nil {
		s.names = map[string]string{}
	}
	id := fmt.Sprintf("session_%d", len(s.requests))
	response := createResponseForFacts(s.t, id, request.Artifacts)
	response.PublishSession.ArtifactProtocol = "maven"
	for index := range response.Plan.Artifacts {
		artifact := &response.Plan.Artifacts[index]
		artifact.PublicationAttemptID = fmt.Sprintf("attempt_%d", index)
		artifact.Completion.URL = response.Plan.Wait.URL + "/artifacts/" + artifact.PublicationAttemptID + "/complete"
		s.names[artifact.Completion.URL] = artifact.Artifact.Filename
	}
	return response, nil
}

func (s *mavenServer) CompleteUpload(_ context.Context, _ string, completion CompletionInstruction, _ UploadResult) error {
	if s.complete != nil {
		return s.complete(s.names[completion.URL])
	}
	return nil
}

func (s *mavenServer) GetStatus(context.Context, string, string) (PublishSessionStatusResponse, error) {
	session := len(s.requests)
	status := statusResponse(fmt.Sprintf("session_%d", session), "ready", createResponseForFacts(s.t, "x", s.requests[session-1].Artifacts).Plan.Artifacts)
	for index, fact := range s.requests[session-1].Artifacts {
		status.Artifacts[index].Package.Name, status.Artifacts[index].Package.Version = fact.PackageName, fact.PackageVersion
	}
	if s.status != nil {
		if err := s.status(session, &status); err != nil {
			return PublishSessionStatusResponse{}, err
		}
	}
	return status, nil
}

type quietUploader struct{}

func (quietUploader) Upload(ctx context.Context, _ PlannedArtifact, _ string, _ UploadOptions, _ io.Writer) (UploadResult, error) {
	return UploadResult{PartCount: 1, UploadID: "upload"}, ctx.Err()
}

func runMavenPublish(t *testing.T, server *mavenServer, config Config, paths ...string) (Result, string, error) {
	t.Helper()
	server.t = t
	config.Feed, config.Wait = "your-org/npm", true
	var stderr bytes.Buffer
	result, _, err := Run(context.Background(), config, paths, Dependencies{
		Client:      server,
		Env:         mapLookup(map[string]string{DefaultTokenEnv: "pm_publish_token"}),
		ResumeStore: nil,
		Sleep:       func(context.Context, time.Duration) error { return nil },
		Uploader:    quietUploader{},
	}, &stderr)
	return result, stderr.String(), err
}

func TestPublishReadsAMavenRepositoryFolder(t *testing.T) {
	jarSHA1 := func(content string) string {
		sum := sha1.Sum([]byte(content))
		return hex.EncodeToString(sum[:])
	}
	folder := writeTree(t, map[string]string{
		"org/acme/lib/maven-metadata.xml":                  "<metadata/>",
		"org/acme/lib/maven-metadata.xml.sha1":             "not even a checksum",
		"org/acme/lib/1.2.0/lib-1.2.0.pom":                 `<project><parent><groupId>org.acme</groupId><version>${revision}</version></parent><artifactId>lib</artifactId></project>`,
		"org/acme/lib/1.2.0/lib-1.2.0-build.pom":           "<project/>",
		"org/acme/lib/1.2.0/lib-1.2.0.module":              "{}",
		"org/acme/lib/1.2.0/lib-1.2.0.jar":                 "code",
		"org/acme/lib/1.2.0/lib-1.2.0.jar.sha1":            jarSHA1("code") + "\n",
		"org/acme/lib/1.2.0/lib-1.2.0.jar.asc":             "signature",
		"org/acme/lib/1.2.0/lib-1.2.0.jar.asc.sha1":        strings.ToUpper(jarSHA1("signature")) + "  lib-1.2.0.jar.asc",
		"org/acme/lib/1.2.0/lib-1.2.0-sources.tar.gz":      "sources",
		"org/acme/lib-core/2.0/lib-core-2.0.pom":           mavenPOM("org.acme", "lib-core", "2.0"),
		"org/acme/lib-core/2.0/lib-core-2.0-jvm.jar":       "jvm",
		"org/acme/.DS_Store":                               "x",
		"org/acme/lib-core/2.0-rc-1/lib-core-2.0-rc-1.pom": "not xml, so PackageMaze decides",
	})
	server := &mavenServer{}
	result, stderr, err := runMavenPublish(t, server, Config{}, folder)
	if err != nil {
		t.Fatal(err)
	}
	if len(server.requests) != 1 || result.PublishSessions != nil || result.State != "ready" || result.ArtifactProtocol != "maven" {
		t.Fatalf("requests = %d, result = %#v", len(server.requests), result)
	}
	var sent []string
	for _, fact := range server.requests[0].Artifacts {
		sent = append(sent, fact.PackageName+" "+fact.PackageVersion+" "+fact.Filename)
	}
	want := []string{
		"org.acme:lib 1.2.0 lib-1.2.0-build.pom",
		"org.acme:lib 1.2.0 lib-1.2.0-sources.tar.gz",
		"org.acme:lib 1.2.0 lib-1.2.0.jar",
		"org.acme:lib 1.2.0 lib-1.2.0.jar.asc",
		"org.acme:lib 1.2.0 lib-1.2.0.module",
		"org.acme:lib 1.2.0 lib-1.2.0.pom",
		"org.acme:lib-core 2.0 lib-core-2.0-jvm.jar",
		"org.acme:lib-core 2.0 lib-core-2.0.pom",
		"org.acme:lib-core 2.0-rc-1 lib-core-2.0-rc-1.pom",
	}
	if !slices.Equal(sent, want) {
		t.Fatalf("sent =\n%s", strings.Join(sent, "\n"))
	}
	if fact := server.requests[0].Artifacts[2]; fact.SizeBytes != 4 || fact.SHA256 != sha256Hex("code") || fact.ContentType == "" {
		t.Fatalf("fact = %#v", fact)
	}
	for _, line := range []string{"Publishing 3 releases with 9 files in 1 Publish Session\n", "1 of 3: org.acme:lib:1.2.0 published\n", "3 of 3: org.acme:lib-core:2.0-rc-1 published\n"} {
		if !strings.Contains(stderr, line) {
			t.Fatalf("stderr = %q, want %q", stderr, line)
		}
	}
	var text bytes.Buffer
	if err := Write(result, FormatText, &text); err != nil || !strings.Contains(text.String(), "lib-1.2.0.jar ready org.acme:lib:1.2.0\n") {
		t.Fatalf("text = %q, err = %v", text.String(), err)
	}
}

func TestPublishFollowsALinkToTheMavenFolderItself(t *testing.T) {
	files := map[string]string{}
	addRelease(files, "org.acme", "lib", "1.0", 1)
	link := filepath.Join(t.TempDir(), "staging")
	if err := os.Symlink(writeTree(t, files), link); err != nil {
		t.Skipf("symbolic links are not available: %v", err)
	}
	if result, _, err := runMavenPublish(t, &mavenServer{}, Config{}, link); err != nil || len(result.Artifacts) != 1 {
		t.Fatalf("result = %#v, err = %v", result, err)
	}
}

func TestPublishChecksTheWholeMavenFolderFirst(t *testing.T) {
	const good = "a/good/1.0/good-1.0.pom"
	many := map[string]string{}
	addRelease(many, "org.acme", "big", "1.0", 97)
	for _, test := range []struct {
		name  string
		files map[string]string
		want  string
	}{
		{"snapshot", map[string]string{"org/acme/lib/1.0-SNAPSHOT/lib-1.0-20260102.030405-1.pom": "x"}, "org.acme:lib:1.0-SNAPSHOT is a snapshot"},
		{"timestamped snapshot", map[string]string{"org/acme/lib/1.0-20260102.030405-1/lib-1.0-20260102.030405-1.pom": "x"}, "is a snapshot"},
		{"no POM", map[string]string{"org/acme/lib/1.0/lib-1.0.jar": "x"}, "org.acme:lib:1.0: it has no POM; lib-1.0.pom is missing"},
		{"build POM only", map[string]string{"org/acme/lib/1.0/lib-1.0-build.pom": "x"}, "it has no POM"},
		{"too shallow", map[string]string{"lib-1.0.jar": "x"}, "lib-1.0.jar is not in a <group>/<artifact>/<version> folder"},
		{"another artifact's file", map[string]string{"org/acme/lib/1.0/other-1.0.jar": "x"}, "has to be called lib-1.0 followed by"},
		{"another version's file", map[string]string{"org/acme/lib/1.0/lib-1.01.jar": "x"}, "does not belong to a release"},
		{"classifier without extension", map[string]string{"org/acme/lib/1.0/lib-1.0-sources": "x"}, "does not belong to a release"},
		{"local repository", map[string]string{"org/acme/lib/1.0/_remote.repositories": "x"}, "does not belong to a release"},
		{"wrong checksum", map[string]string{"org/acme/lib/1.0/lib-1.0.pom": mavenPOM("org.acme", "lib", "1.0"), "org/acme/lib/1.0/lib-1.0.pom.md5": strings.Repeat("0", 32)}, "lib-1.0.pom does not match its md5 checksum"},
		{"empty checksum", map[string]string{"org/acme/lib/1.0/lib-1.0.pom": mavenPOM("org.acme", "lib", "1.0"), "org/acme/lib/1.0/lib-1.0.pom.sha512": ""}, "holds no checksum"},
		{"checksum without its file", map[string]string{"org/acme/lib/1.0/lib-1.0.pom": mavenPOM("org.acme", "lib", "1.0"), "org/acme/lib/1.0/lib-1.0.jar.sha1": "x"}, "checksum for lib-1.0.jar, but the file is missing"},
		{"folder one level too high", map[string]string{"staging/org/acme/lib/1.0/lib-1.0.pom": mavenPOM("org.acme", "lib", "1.0")}, "the POM states the groupId org.acme, but the folder path gives staging.org.acme"},
		{"POM of another version", map[string]string{"org/acme/lib/1.0/lib-1.0.pom": mavenPOM("org.acme", "lib", "2.0")}, "the POM states the version 2.0, but the folder path gives 1.0"},
		{"more than 96 files", many, "org.acme:big:1.0: it has 97 files, and PackageMaze takes releases of up to 96"},
	} {
		t.Run(test.name, func(t *testing.T) {
			test.files[good] = mavenPOM("a", "good", "1.0")
			server := &mavenServer{}
			_, _, err := runMavenPublish(t, server, Config{}, writeTree(t, test.files))
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("err = %v, want %q", err, test.want)
			}
			if len(server.requests) != 0 {
				t.Fatalf("requests = %d, want none", len(server.requests))
			}
		})
	}

	t.Run("symbolic link", func(t *testing.T) {
		folder := writeTree(t, map[string]string{good: mavenPOM("a", "good", "1.0")})
		if err := os.Symlink(filepath.Join(folder, filepath.FromSlash(good)), filepath.Join(folder, "a", "good", "1.0", "good-1.0.jar")); err != nil {
			t.Skipf("symbolic links are not available: %v", err)
		}
		if _, _, err := runMavenPublish(t, &mavenServer{}, Config{}, folder); err == nil || !strings.Contains(err.Error(), "good-1.0.jar is a symbolic link") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("nothing to publish", func(t *testing.T) {
		if _, _, err := runMavenPublish(t, &mavenServer{}, Config{}, t.TempDir()); err == nil || !strings.Contains(err.Error(), "has no Maven release in it") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("folder next to another path", func(t *testing.T) {
		folder := writeTree(t, map[string]string{good: mavenPOM("a", "good", "1.0")})
		if _, _, err := runMavenPublish(t, &mavenServer{}, Config{}, folder, folder); err == nil || !strings.Contains(err.Error(), "has to be the only path") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("hints", func(t *testing.T) {
		folder := writeTree(t, map[string]string{good: mavenPOM("a", "good", "1.0")})
		if _, _, err := runMavenPublish(t, &mavenServer{}, Config{VersionHint: "1.0"}, folder); err == nil || !strings.Contains(err.Error(), "do not apply to a Maven repository folder") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("signature over 64 KiB", func(t *testing.T) {
		folder := writeTree(t, map[string]string{good: mavenPOM("a", "good", "1.0"), good + ".asc": strings.Repeat("x", 64*1024+1)})
		server := &mavenServer{}
		if _, _, err := runMavenPublish(t, server, Config{}, folder); err == nil || !strings.Contains(err.Error(), "a:good:1.0: good-1.0.pom.asc: it has 65537 bytes") || len(server.requests) != 0 {
			t.Fatalf("err = %v, requests = %d", err, len(server.requests))
		}
	})
	const mib = 1024 * 1024
	for name, limit := range map[string]int64{"a-1.pom": mib, "a-1-build.pom": mib, "a-1.module": 4 * mib, "a-1.jar.asc": 64 * 1024, "a-1.pom.asc": 64 * 1024, "a-1.jar": 1024 * mib} {
		if err := checkMavenFileSize(name, limit); err != nil {
			t.Errorf("%s at its limit: %v", name, err)
		}
		if err := checkMavenFileSize(name, limit+1); err == nil {
			t.Errorf("%s with %d bytes was accepted", name, limit+1)
		}
	}
}

func sessionReleases(server *mavenServer) []string {
	var sessions []string
	for _, request := range server.requests {
		var labels []string
		for _, fact := range request.Artifacts {
			if label := fact.PackageName + ":" + fact.PackageVersion; !slices.Contains(labels, label) {
				labels = append(labels, label)
			}
		}
		sessions = append(sessions, fmt.Sprintf("%d %s", len(request.Artifacts), strings.Join(labels, " ")))
	}
	return sessions
}

func TestPublishSplitsMavenReleasesWholeAndTheSameWayEachTime(t *testing.T) {
	files := map[string]string{}
	addRelease(files, "org.acme", "a", "1.0", 60)
	addRelease(files, "org.acme", "b", "1.0", 40)
	addRelease(files, "org.acme", "c", "1.0", 36)
	addRelease(files, "org.acme", "d", "1.0", 96)
	addRelease(files, "org.other", "a", "1.0", 1)
	want := []string{"96 org.acme:a:1.0 org.acme:c:1.0", "41 org.acme:b:1.0 org.other:a:1.0", "96 org.acme:d:1.0"}
	if len(files) != 233 {
		t.Fatalf("files = %d", len(files))
	}
	folder := writeTree(t, files)
	var plans []string
	for range 2 {
		server := &mavenServer{}
		result, _, err := runMavenPublish(t, server, Config{}, folder)
		if err != nil {
			t.Fatal(err)
		}
		if got := sessionReleases(server); !slices.Equal(got, want) {
			t.Fatalf("sessions = %q, want %q", got, want)
		}
		if len(result.Artifacts) != 233 || len(result.PublishSessions) != 3 || !slices.Equal(result.PublishSessions[1].Packages, []string{"org.acme:b:1.0", "org.other:a:1.0"}) {
			t.Fatalf("sessions = %#v", result.PublishSessions)
		}
		content, err := json.Marshal([]any{server.requests[0].Artifacts, server.requests[1].Artifacts, server.requests[2].Artifacts})
		if err != nil {
			t.Fatal(err)
		}
		plans = append(plans, string(content))
	}
	if plans[0] != plans[1] {
		t.Fatal("two runs over one folder sent different plans, so an interrupted session could not be resumed")
	}
}

// threeSessions holds a and b in the first session, c in the second, and d in
// the third.
func threeSessions(t *testing.T) string {
	files := map[string]string{}
	addRelease(files, "org.acme", "a", "1.0", 2)
	addRelease(files, "org.acme", "b", "1.0", 2)
	addRelease(files, "org.acme", "c", "1.0", 95)
	addRelease(files, "org.acme", "d", "1.0", 96)
	return writeTree(t, files)
}

func releaseStates(result Result) []string {
	var states []string
	for _, artifact := range result.Artifacts {
		if state := artifact.PackageName + " " + artifact.State; !slices.Contains(states, state) {
			states = append(states, state)
		}
	}
	return states
}

func TestPublishNamesTheMavenReleasesThatFailed(t *testing.T) {
	failB := func(session int, status *PublishSessionStatusResponse) error {
		if session == 1 {
			status.PublishSession.State = "error"
			for index := range status.Artifacts {
				if artifact := &status.Artifacts[index]; strings.HasPrefix(artifact.Artifact.Filename, "b-") {
					artifact.State = "ready"
					if strings.HasSuffix(artifact.Artifact.Filename, ".pom") {
						artifact.State = "error"
						artifact.Error = &Diagnostic{Message: "The POM names another release."}
					}
				}
			}
		}
		return nil
	}
	// Two files are sent at a time, so the refusal waits for the others.
	var others sync.WaitGroup
	others.Add(3)
	for _, test := range []struct {
		name   string
		server *mavenServer
		states []string
		lines  string
		err    []string
		total  string
	}{
		{
			name:   "one release of a session fails",
			server: &mavenServer{status: failB},
			states: []string{"org.acme:a ready", "org.acme:b ready", "org.acme:b error", "org.acme:c not_started", "org.acme:d not_started"},
			lines:  "1 of 4: org.acme:a:1.0 published\n2 of 4: org.acme:b:1.0 failed\n3 of 4: org.acme:c:1.0 not started\n4 of 4: org.acme:d:1.0 not started\n",
			err:    []string{"Publish Session 1 of 3: b-1.0.pom: The POM names another release.", "When the cause is fixed, run the same command again"},
			total:  "error",
		},
		{
			name: "session refused",
			server: &mavenServer{create: func(session int) error {
				if session == 2 {
					return &StatusError{StatusCode: http.StatusUnauthorized}
				}
				return nil
			}},
			states: []string{"org.acme:a ready", "org.acme:b ready", "org.acme:c error", "org.acme:d not_started"},
			lines:  "3 of 4: org.acme:c:1.0 failed\n4 of 4: org.acme:d:1.0 not started\n",
			err:    []string{"org.acme:c:1.0: the Token worked for the Publish Session before", "get a new Token"},
			total:  "error",
		},
		{
			name: "a file is refused after another release arrived",
			server: &mavenServer{complete: func(filename string) error {
				if filename == "b-1.0.pom" {
					others.Wait()
					return &StatusError{StatusCode: http.StatusBadRequest}
				}
				others.Done()
				return nil
			}},
			states: []string{"org.acme:a unknown", "org.acme:b error", "org.acme:c not_started", "org.acme:d not_started"},
			lines:  "1 of 4: org.acme:a:1.0 has an unknown result\n2 of 4: org.acme:b:1.0 failed\n",
			err:    []string{"HTTP 400"},
			total:  "error",
		},
		{
			name: "status is lost",
			server: &mavenServer{status: func(session int, _ *PublishSessionStatusResponse) error {
				if session == 3 {
					return &StatusError{StatusCode: http.StatusNotFound}
				}
				return nil
			}},
			states: []string{"org.acme:a ready", "org.acme:b ready", "org.acme:c ready", "org.acme:d unknown"},
			lines:  "4 of 4: org.acme:d:1.0 has an unknown result\n",
			err:    []string{"org.acme:d:1.0: ", "Run the same command again to learn the result"},
			total:  "unknown",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			result, stderr, err := runMavenPublish(t, test.server, Config{}, threeSessions(t))
			if err == nil {
				t.Fatal("publish succeeded")
			}
			for _, want := range test.err {
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("err = %v, want %q", err, want)
				}
			}
			if !slices.Equal(releaseStates(result), test.states) || result.State != test.total {
				t.Fatalf("state = %s, states = %q", result.State, releaseStates(result))
			}
			if !strings.Contains(stderr, test.lines) {
				t.Fatalf("stderr = %q, want %q", stderr, test.lines)
			}
		})
	}
}

func TestPublishWaitsForEveryMavenFileAfterOneFailed(t *testing.T) {
	files := map[string]string{}
	addRelease(files, "org.acme", "core", "1.0", 1)
	addRelease(files, "org.other", "core", "1.0", 1)
	folder := writeTree(t, files)
	for _, test := range []struct {
		name    string
		reverse bool
		settles bool
		want    []string
		line    string
	}{
		{"until it is final", false, true, []string{"org.acme:core error", "org.other:core ready"}, "2 of 2: org.other:core:1.0 published\n"},
		{"in another order", true, true, []string{"org.acme:core error", "org.other:core ready"}, "2 of 2: org.other:core:1.0 published\n"},
		{"up to the time limit", false, false, []string{"org.acme:core error", "org.other:core processing"}, "2 of 2: org.other:core:1.0 has an unknown result\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			checks := 0
			server := &mavenServer{status: func(_ int, status *PublishSessionStatusResponse) error {
				checks++
				status.PublishSession.State = "error"
				status.Artifacts[0].State = "error"
				status.Artifacts[0].Error = &Diagnostic{Message: "Other content is published."}
				if checks < 3 || !test.settles {
					status.Artifacts[1].State = "processing"
				}
				if test.reverse {
					slices.Reverse(status.Artifacts)
					status.Artifacts = append(status.Artifacts, ArtifactStatus{State: "ready"})
				}
				return nil
			}}
			server.t = t
			now := time.Date(2030, time.January, 2, 3, 0, 0, 0, time.UTC)
			var stderr bytes.Buffer
			result, _, err := Run(context.Background(), Config{Feed: "your-org/npm", Wait: true}, []string{folder}, Dependencies{
				Client: server,
				Env:    mapLookup(map[string]string{DefaultTokenEnv: "pm_publish_token"}),
				Now:    func() time.Time { return now },
				Sleep: func(_ context.Context, wait time.Duration) error {
					now = now.Add(wait)
					return nil
				},
				Uploader: quietUploader{},
			}, &stderr)
			if err == nil || !strings.Contains(err.Error(), "Other content is published.") {
				t.Fatalf("err = %v", err)
			}
			if len(server.requests) != 1 || !slices.Equal(releaseStates(result), test.want) {
				t.Fatalf("requests = %d, states = %q", len(server.requests), releaseStates(result))
			}
			if !strings.HasSuffix(stderr.String(), "1 of 2: org.acme:core:1.0 failed\n"+test.line) {
				t.Fatalf("stderr = %q", stderr.String())
			}
			if test.settles && checks != 3 {
				t.Fatalf("status checks = %d, want 3", checks)
			}
		})
	}
}

func TestPublishShowsTheApprovalLinkOfEveryMavenSession(t *testing.T) {
	server := &mavenServer{status: func(session int, status *PublishSessionStatusResponse) error {
		status.PublishSession.PublishApproval = &PublishApproval{State: PublishApprovalAwaiting, RunURL: fmt.Sprintf("https://app.example.com/runs/%d", session)}
		return nil
	}}
	result, stderr, err := runMavenPublish(t, server, Config{}, threeSessions(t))
	if err != nil {
		t.Fatal(err)
	}
	for session := 1; session <= 3; session++ {
		link := fmt.Sprintf("https://app.example.com/runs/%d", session)
		if !strings.Contains(stderr, link) || result.PublishSessions[session-1].PublishApproval.RunURL != link {
			t.Fatalf("link %s is missing: %q", link, stderr)
		}
	}
	if !strings.Contains(stderr, "org.acme:c:1.0 is waiting for an Organization Admin's approval") || !strings.Contains(stderr, "4 of 4: org.acme:d:1.0 waits for approval\n") {
		t.Fatalf("stderr = %q", stderr)
	}
}
