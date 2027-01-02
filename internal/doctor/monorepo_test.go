package doctor

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestWorkflowParsesSetupMazeFeedsList(t *testing.T) {
	dir := writeFixture(t, map[string]string{
		".npmrc": "registry=" + fixtureFeedBaseURL + "\n",
		"backend/pyproject.toml": `[[tool.uv.index]]
name = "packagemaze"
url = "` + fixtureSimpleURL + `"
publish-url = "` + fixtureLegacyURL + `"
default = true
authenticate = "always"
`,
		".github/workflows/ci.yml": `name: CI
on: [push]
permissions:
  contents: read
  id-token: write
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/setup-node@v6
      - uses: astral-sh/setup-uv@v5
      - uses: packagemaze/setup-maze@v0.0.20
        with:
          feeds: |
            acme/npm
            acme/pypi
          purpose: install
      - run: npm ci && uv sync
`,
		".github/workflows/comma.yml": `name: Comma
on: [push]
jobs:
  missing-perm:
    runs-on: ubuntu-latest
    steps:
      - uses: packagemaze/setup-maze@v0.0.20
        with:
          feeds: acme/npm, acme/pypi
`,
	})
	report := runDoctor(t, Config{Dir: dir, Offline: true}, map[string]string{"MAZE_TOKEN": "pm_live_secret"}, &fakeProber{})

	missing := requireCode(t, report, "ci_missing_id_token_permission", StatusFail)
	if missing.Source != ".github/workflows/comma.yml" {
		t.Fatalf("missing id-token source = %q", missing.Source)
	}
	forbidCode(t, report, "multiple_feeds_configured")
	forbidCode(t, report, "ci_feed_mismatch")
	forbidCode(t, report, "feed_protocol_conflict")

	bySlug := map[string]FeedReport{}
	for _, feed := range report.Feeds {
		bySlug[feed.Slug()] = feed
	}
	if len(bySlug) != 2 {
		t.Fatalf("feeds = %#v", report.Feeds)
	}
	if bySlug["acme/npm"].Protocol != ProtocolNpm || !slices.Contains(bySlug["acme/npm"].Sources, ".github/workflows/ci.yml") || !slices.Contains(bySlug["acme/npm"].Sources, ".github/workflows/comma.yml") {
		t.Fatalf("npm feed = %#v", bySlug["acme/npm"])
	}
	if bySlug["acme/pypi"].Protocol != ProtocolPyPI || !slices.Contains(bySlug["acme/pypi"].Sources, "backend/pyproject.toml") || !slices.Contains(bySlug["acme/pypi"].Sources, ".github/workflows/ci.yml") {
		t.Fatalf("pypi feed = %#v", bySlug["acme/pypi"])
	}
}

func TestMixedNodeAndPythonJobDoesNotClassifyPyPIFeedAsNpm(t *testing.T) {
	t.Run("ambiguous workflow-only Feed stays unknown and is not probed as npm", func(t *testing.T) {
		dir := writeFixture(t, map[string]string{
			".npmrc": "registry=" + fixtureFeedBaseURL + "\n",
			".github/workflows/polyglot.yml": `name: Polyglot
on: [push]
permissions:
  contents: read
  id-token: write
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/setup-node@v6
      - uses: astral-sh/setup-uv@v5
      - uses: packagemaze/setup-maze@v0.0.20
        with:
          feed: acme/npm
      - uses: packagemaze/setup-maze@v0.0.20
        with:
          feed: acme/pypi
      - run: npm ci && uv sync
`,
		})
		prober := &fakeProber{results: map[ArtifactProtocol]ProbeResult{
			ProtocolNpm:  {Outcome: ProbeAccepted, StatusCode: 200},
			ProtocolPyPI: {Outcome: ProbeAccepted, StatusCode: 200},
		}}
		report := runDoctor(t, Config{Dir: dir}, map[string]string{"MAZE_TOKEN": "pm_live_secret"}, prober)
		if report.Status != StatusPass {
			t.Fatalf("status = %q, checks = %v", report.Status, codes(report))
		}
		forbidCode(t, report, "multiple_feeds_configured")
		forbidCode(t, report, "ci_feed_mismatch")
		forbidCode(t, report, "feed_protocol_conflict")
		forbidCode(t, report, "feed_not_found")

		for _, req := range prober.requests {
			if req.Feed.Slug() == "acme/pypi" {
				t.Fatalf("ambiguous workflow-only Feed acme/pypi was probed speculatively: %#v", req)
			}
		}
		requireNotChecked(t, report, "live_token_check", "Feed acme/pypi was not probed")

		// Explicit --feed still probes an ambiguous workflow Feed.
		explicitProber := &fakeProber{results: map[ArtifactProtocol]ProbeResult{
			ProtocolNpm:  {Outcome: ProbeFeedNotFound, StatusCode: 404},
			ProtocolPyPI: {Outcome: ProbeAccepted, StatusCode: 200},
		}}
		explicitReport := runDoctor(t, Config{Dir: dir, Feed: "acme/pypi"}, map[string]string{"MAZE_TOKEN": "pm_live_secret"}, explicitProber)
		if explicitReport.Status != StatusPass {
			t.Fatalf("explicit --feed status = %q, checks = %v", explicitReport.Status, codes(explicitReport))
		}
		requireCode(t, explicitReport, "read_token_ready", StatusPass)
	})

	t.Run("step-local output wiring and secret-id infer per-step protocols in polyglot job", func(t *testing.T) {
		dir := writeFixture(t, map[string]string{
			".npmrc": "registry=" + fixtureFeedBaseURL + "\n",
			".github/workflows/release.yml": `name: Release
on: [push]
permissions:
  contents: read
  id-token: write
jobs:
  release:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/setup-node@v6
      - uses: astral-sh/setup-uv@v5
      - id: npm-docker
        uses: packagemaze/setup-maze@v0.0.20
        with:
          feed: acme/npm
          purpose: docker-build
          secret-id: packagemaze_npm
      - id: pypi-docker
        uses: packagemaze/setup-maze@v0.0.20
        with:
          feed: acme/pypi
          purpose: docker-build
          secret-id: packagemaze_pypi
      - id: pypi-install
        uses: packagemaze/setup-maze@v0.0.20
        with:
          feed: acme/pypi-tools
      - run: uv sync
        env:
          UV_INDEX_PACKAGEMAZE_PASSWORD: ${{ steps.pypi-install.outputs.token }}
      - run: npm ci
`,
		})
		prober := &fakeProber{results: map[ArtifactProtocol]ProbeResult{
			ProtocolNpm:  {Outcome: ProbeAccepted, StatusCode: 200},
			ProtocolPyPI: {Outcome: ProbeAccepted, StatusCode: 200},
		}}
		report := runDoctor(t, Config{Dir: dir}, map[string]string{"MAZE_TOKEN": "pm_live_secret"}, prober)
		forbidCode(t, report, "ci_feed_mismatch")
		forbidCode(t, report, "feed_protocol_conflict")

		probedBySlug := map[string][]ArtifactProtocol{}
		for _, req := range prober.requests {
			probedBySlug[req.Feed.Slug()] = append(probedBySlug[req.Feed.Slug()], req.Protocol)
		}
		if !slices.Equal(probedBySlug["acme/npm"], []ArtifactProtocol{ProtocolNpm}) {
			t.Fatalf("acme/npm probes = %v", probedBySlug["acme/npm"])
		}
		if !slices.Equal(probedBySlug["acme/pypi"], []ArtifactProtocol{ProtocolPyPI}) {
			t.Fatalf("acme/pypi probes = %v", probedBySlug["acme/pypi"])
		}
		if !slices.Equal(probedBySlug["acme/pypi-tools"], []ArtifactProtocol{ProtocolPyPI}) {
			t.Fatalf("acme/pypi-tools probes = %v", probedBySlug["acme/pypi-tools"])
		}
	})
}

func TestPolyglotMonorepoDiscoversNestedProjectsAndResolvesFeeds(t *testing.T) {
	dir := writeFixture(t, map[string]string{
		".npmrc":          "registry=" + fixtureFeedBaseURL + "\n",
		"frontend/.npmrc": "registry=" + fixtureFeedBaseURL + "\n",
		"backend/pyproject.toml": `[[tool.uv.index]]
name = "packagemaze"
url = "` + fixtureSimpleURL + `"
publish-url = "` + fixtureLegacyURL + `"
default = true
authenticate = "always"
`,
		"services/dotnet/NuGet.Config": `<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <clear />
    <add key="packagemaze" value="https://pkg.packagemaze.com/acme/dotnet/v3/index.json" />
  </packageSources>
</configuration>
`,
		"services/java/settings.xml": `<settings>
  <mirrors>
    <mirror>
      <id>packagemaze</id>
      <mirrorOf>*</mirrorOf>
      <url>https://pkg.packagemaze.com/acme/jars/</url>
    </mirror>
  </mirrors>
</settings>
`,
		".github/workflows/ci.yml": `name: CI
on: [push]
permissions:
  contents: read
  id-token: write
jobs:
  all:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/setup-node@v6
      - uses: astral-sh/setup-uv@v5
      - uses: packagemaze/setup-maze@v0.0.20
        with:
          feeds: |
            acme/npm
            acme/pypi
      - uses: packagemaze/setup-maze@v0.0.20
        with:
          feed: acme/pypi
          purpose: docker-build
      - run: npm ci && uv sync
`,
	})
	prober := &fakeProber{results: map[ArtifactProtocol]ProbeResult{
		ProtocolNpm:   {Outcome: ProbeAccepted, StatusCode: 200},
		ProtocolPyPI:  {Outcome: ProbeAccepted, StatusCode: 200},
		ProtocolNuGet: {Outcome: ProbeAccepted, StatusCode: 200},
		ProtocolMaven: {Outcome: ProbeAccepted, StatusCode: 200},
	}}
	report := runDoctor(t, Config{Dir: dir}, map[string]string{"MAZE_TOKEN": "pm_live_secret"}, prober)
	if report.Status != StatusPass {
		t.Fatalf("status = %q, checks = %v", report.Status, codes(report))
	}
	forbidCode(t, report, "multiple_feeds_configured")
	forbidCode(t, report, "ci_feed_mismatch")
	forbidCode(t, report, "feed_protocol_conflict")

	feedsBySlug := map[string]FeedReport{}
	for _, feed := range report.Feeds {
		feedsBySlug[feed.Slug()] = feed
	}
	wantProtocols := map[string]ArtifactProtocol{
		"acme/npm":    ProtocolNpm,
		"acme/pypi":   ProtocolPyPI,
		"acme/dotnet": ProtocolNuGet,
		"acme/jars":   ProtocolMaven,
	}
	if len(feedsBySlug) != len(wantProtocols) {
		t.Fatalf("feeds = %#v", report.Feeds)
	}
	for slug, wantProto := range wantProtocols {
		got, ok := feedsBySlug[slug]
		if !ok || got.Protocol != wantProto {
			t.Fatalf("feed %s = %#v, want protocol %q", slug, got, wantProto)
		}
	}
	if !slices.Contains(feedsBySlug["acme/npm"].Sources, ".npmrc") || !slices.Contains(feedsBySlug["acme/npm"].Sources, "frontend/.npmrc") {
		t.Fatalf("npm sources = %v", feedsBySlug["acme/npm"].Sources)
	}
	if !slices.Contains(feedsBySlug["acme/pypi"].Sources, "backend/pyproject.toml") {
		t.Fatalf("pypi sources = %v", feedsBySlug["acme/pypi"].Sources)
	}

	for _, req := range prober.requests {
		if want := wantProtocols[req.Feed.Slug()]; req.Protocol != want {
			t.Fatalf("feed %s probed with %q, want %q", req.Feed.Slug(), req.Protocol, want)
		}
	}
}

func TestNestedProjectScanSkipsIgnoredDirsSymlinksAndRespectsDirScope(t *testing.T) {
	dir := writeFixture(t, map[string]string{
		"frontend/.npmrc":                   "registry=" + fixtureFeedBaseURL + "\n",
		"backend/pyproject.toml":            "[[tool.uv.index]]\nname = \"packagemaze\"\nurl = \"" + fixtureSimpleURL + "\"\ndefault = true\nauthenticate = \"always\"\n",
		"node_modules/pkg/.npmrc":           "registry=https://pkg.packagemaze.com/acme/from-node-modules/\n",
		".venv/lib/pyproject.toml":          "[[tool.uv.index]]\nname = \"x\"\nurl = \"https://pkg.packagemaze.com/acme/from-venv/simple/\"\ndefault = true\n",
		"vendor/pkg/.npmrc":                 "registry=https://pkg.packagemaze.com/acme/from-vendor/\n",
		"testdata/fixture/.npmrc":           "registry=https://pkg.packagemaze.com/acme/from-testdata/\n",
		"subrepo/.git/HEAD":                 "ref: refs/heads/main\n",
		"subrepo/.npmrc":                    "registry=https://pkg.packagemaze.com/acme/from-subrepo/\n",
		"a/b/c/d/e/too-deep/pyproject.toml": "[[tool.uv.index]]\nname = \"x\"\nurl = \"https://pkg.packagemaze.com/acme/from-deep/simple/\"\ndefault = true\n",
	})
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, ".npmrc"), []byte("registry=https://pkg.packagemaze.com/acme/from-symlink/\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Symlink(outside, filepath.Join(dir, "linked"))

	rootReport := runDoctor(t, Config{Dir: dir, Offline: true}, map[string]string{"MAZE_TOKEN": "pm_live_secret"}, &fakeProber{})
	var rootSlugs []string
	for _, feed := range rootReport.Feeds {
		rootSlugs = append(rootSlugs, feed.Slug())
	}
	if !slices.Equal(rootSlugs, []string{"acme/pypi", "acme/npm"}) && !slices.Equal(rootSlugs, []string{"acme/npm", "acme/pypi"}) {
		t.Fatalf("unexpected feeds discovered at root: %v", rootSlugs)
	}

	// Diagnosing --dir frontend must not scan sibling backend/.
	frontendReport := runDoctor(t, Config{Dir: filepath.Join(dir, "frontend"), Offline: true}, map[string]string{"MAZE_TOKEN": "pm_live_secret"}, &fakeProber{})
	if len(frontendReport.Feeds) != 1 || frontendReport.Feeds[0].Slug() != "acme/npm" {
		t.Fatalf("--dir frontend feeds = %#v", frontendReport.Feeds)
	}
}

func TestCIFeedMismatchMatchesWithinSameProtocolOnly(t *testing.T) {
	t.Run("same protocol mismatch still warns", func(t *testing.T) {
		dir := writeFixture(t, map[string]string{
			".npmrc":                   "registry=" + fixtureFeedBaseURL + "\n",
			".github/workflows/ci.yml": strings.ReplaceAll(healthyWorkflow, "acme/npm", "acme/other-npm"),
		})
		report := runDoctor(t, Config{Dir: dir, Offline: true}, map[string]string{"MAZE_TOKEN": "pm_live_secret"}, &fakeProber{})
		mismatch := requireCode(t, report, "ci_feed_mismatch", StatusWarning)
		if mismatch.Feed != "acme/other-npm" {
			t.Fatalf("mismatch = %#v", mismatch)
		}
	})

	t.Run("different protocol without committed config for that protocol does not warn against npmrc", func(t *testing.T) {
		dir := writeFixture(t, map[string]string{
			".npmrc": "registry=" + fixtureFeedBaseURL + "\n",
			".github/workflows/python.yml": `name: Python
on: [push]
permissions:
  contents: read
  id-token: write
jobs:
  py:
    runs-on: ubuntu-latest
    steps:
      - uses: astral-sh/setup-uv@v5
      - uses: packagemaze/setup-maze@v0.0.20
        with:
          feed: acme/pypi
      - run: uv sync
`,
		})
		report := runDoctor(t, Config{Dir: dir, Offline: true}, map[string]string{"MAZE_TOKEN": "pm_live_secret"}, &fakeProber{})
		forbidCode(t, report, "ci_feed_mismatch")
		forbidCode(t, report, "multiple_feeds_configured")
	})
}

func TestNestedProjectScanEnforcesDirectoryBound(t *testing.T) {
	dir := writeFixture(t, map[string]string{
		".npmrc": "registry=" + fixtureFeedBaseURL + "\n",
	})
	for i := range maxNestedDirs + 5 {
		sub := filepath.Join(dir, fmt.Sprintf("d%04d", i))
		if err := os.Mkdir(sub, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	report := runDoctor(t, Config{Dir: dir, Offline: true}, map[string]string{"MAZE_TOKEN": "pm_live_secret"}, &fakeProber{})
	requireNotChecked(t, report, "nested_project_scan", "Stopped scanning nested directories")
}
