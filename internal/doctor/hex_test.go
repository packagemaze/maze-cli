package doctor

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/packagemaze/maze-cli/internal/hexrepo"
)

const (
	fixtureHexURL = "https://pkg.packagemaze.com/acme/hex"
	// ssh-keygen -lf printed this fingerprint for the key below.
	fixtureHexFingerprint = "SHA256:bksi0yyrrgI167e97NrXT/PAQ/YkK6Pay+OkeOVrkMU"
	fixtureHexPublicKey   = `-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0dSqZRcDaL9WrdDj7xC7
yXFAbpuEalme3xB2zfnVu+4A6FAg+eT3UT/D8nLJIohOR25kNtB/OmwZa3GoqAxz
cjbdwNDGu7ARtCELmryb+wyN8Fw6ucdy2TU4tqutOAtV3XzUyulO8AhDcL6/7KkZ
k4hKoRCRDtFJ07BbgJTIPE1vicJv+ES8WIBv+OcNP+z5bhNPopfVI8Oq4M6YwWSR
SVdvhdckc4JU7jlExjgjcMn3k91ohB2PtFJIkZ98QQPFZdp166dZt1m9ZSbI2Rs+
Chk08mREZ9s1ErEji9Hy5jeIOQJspOAXI1pRTAfk/7U0gnBIO53mE/Qid8HBB8P/
sQIDAQAB
-----END PUBLIC KEY-----
`
	fixtureHexPKCS1Key = `-----BEGIN RSA PUBLIC KEY-----
MIIBCgKCAQEA0dSqZRcDaL9WrdDj7xC7yXFAbpuEalme3xB2zfnVu+4A6FAg+eT3
UT/D8nLJIohOR25kNtB/OmwZa3GoqAxzcjbdwNDGu7ARtCELmryb+wyN8Fw6ucdy
2TU4tqutOAtV3XzUyulO8AhDcL6/7KkZk4hKoRCRDtFJ07BbgJTIPE1vicJv+ES8
WIBv+OcNP+z5bhNPopfVI8Oq4M6YwWSRSVdvhdckc4JU7jlExjgjcMn3k91ohB2P
tFJIkZ98QQPFZdp166dZt1m9ZSbI2Rs+Chk08mREZ9s1ErEji9Hy5jeIOQJspOAX
I1pRTAfk/7U0gnBIO53mE/Qid8HBB8P/sQIDAQAB
-----END RSA PUBLIC KEY-----
`
	fixtureECPublicKey = `-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE3lGq1HRtWRlnZ+d/Sl5Pf1OwoLbD
aiUeorTNPVGQgwS9BJHMzQ8o88v8P93LzzvK9xrmFGrk6tj0/zKqw+yLiw==
-----END PUBLIC KEY-----
`
)

func mixProjectWith(hex string) string {
	return `defmodule Demo.MixProject do
  use Mix.Project

  def project do
    [app: :demo, version: "0.1.0", deps: deps(), hex: hex()]
  end

  defp hex do
    [` + hex + `]
  end

  defp deps, do: [{:plug, "~> 1.0"}, {:foo, "~> 1.0", hex: :foo_pkg}]
end
`
}

func offlineHexReport(t *testing.T, files map[string]string, env map[string]string) Report {
	t.Helper()
	return runDoctor(t, Config{Dir: writeFixture(t, files), Offline: true}, env, &fakeProber{})
}

func requireSummary(t *testing.T, item Check, parts ...string) {
	t.Helper()
	for _, part := range parts {
		if !strings.Contains(item.Summary, part) {
			t.Fatalf("summary %q lacks %q", item.Summary, part)
		}
	}
}

func TestHexFingerprintMatchesSSHKeygen(t *testing.T) {
	for name, content := range map[string]string{"spki": fixtureHexPublicKey, "pkcs1": fixtureHexPKCS1Key} {
		key, err := readHexPublicKey(strings.NewReader(content))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := hexFingerprint(key); got != fixtureHexFingerprint {
			t.Fatalf("%s fingerprint = %s", name, got)
		}
	}
}

func TestReadHexPublicKeyRefusesAnythingElse(t *testing.T) {
	for name, body := range map[string]string{
		"empty":         "",
		"html":          "<html>pm_body_secret</html>",
		"ecdsa":         fixtureECPublicKey,
		"two keys":      fixtureHexPublicKey + fixtureHexPublicKey,
		"trailing text": fixtureHexPublicKey + "note",
		"1024 bits": `-----BEGIN PUBLIC KEY-----
MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC338mVsXh6/Muhf28AMydtJDHH
I8urg7WcAjjpD8uiVH2r1AozsDjD8yb6xGl8vksghTjkech7BD/iCBAIG3IAghQC
kBj+pgGcOYE4JUfPMdrUbiiLMxxlIpCHbjAYp25AUmPxJ75gdtfoevJ37DeK74RX
dF3sCAXsLmMQ9kNJ1QIDAQAB
-----END PUBLIC KEY-----
`,
		"bad der":   "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n",
		"oversized": fixtureHexPublicKey + strings.Repeat(" ", maxHexPublicKeyBytes),
	} {
		if key, err := readHexPublicKey(strings.NewReader(body)); err == nil || key != nil {
			t.Fatalf("%s was accepted", name)
		} else if strings.Contains(err.Error(), "pm_body_secret") {
			t.Fatalf("%s error quotes the body: %v", name, err)
		}
	}
}

func TestHTTPProberReadsAHexFeedsPublicKey(t *testing.T) {
	var authorization []string
	body, status := fixtureHexPublicKey, http.StatusOK
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet || request.URL.Path != "/acme/hex/public_key" {
			t.Errorf("request = %s %s", request.Method, request.URL.Path)
		}
		authorization = append(authorization, request.Header.Get("Authorization"))
		writer.WriteHeader(status)
		_, _ = writer.Write([]byte(body))
	}))
	defer server.Close()
	domain, err := newPackageClientDomain(server.URL, true)
	if err != nil {
		t.Fatal(err)
	}
	probe := func() ProbeResult {
		return NewHTTPProber(server.Client(), true).Probe(context.Background(), ProbeRequest{Feed: domain.feed("acme", "hex"), Protocol: ProtocolHex, Token: "pm_good"})
	}
	if result := probe(); result.Outcome != ProbeAccepted || result.Fingerprint != fixtureHexFingerprint {
		t.Fatalf("result = %#v", result)
	}
	if len(authorization) != 1 || authorization[0] != "pm_good" {
		t.Fatalf("Authorization = %q, want the bare Token once", authorization)
	}
	body = "<html>sign in</html>"
	if result := probe(); result.Outcome != ProbeUnexpected || result.Err == nil || strings.Contains(result.Err.Error(), "sign in") {
		t.Fatalf("a page passed as a key: %#v", result)
	}
	for _, refused := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound} {
		status, body = refused, "{}"
		if result := probe(); result.Outcome != ProbeTokenRejected || result.StatusCode != refused {
			t.Fatalf("HTTP %d result = %#v", refused, result)
		}
	}
}

func TestHTTPProberDoesNotFollowAHexRedirect(t *testing.T) {
	elsewhere := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("the redirect target was contacted")
	}))
	defer elsewhere.Close()
	server := httptest.NewServer(http.RedirectHandler(elsewhere.URL, http.StatusFound))
	defer server.Close()
	domain, err := newPackageClientDomain(server.URL, true)
	if err != nil {
		t.Fatal(err)
	}
	result := NewHTTPProber(server.Client(), true).Probe(context.Background(), ProbeRequest{Feed: domain.feed("acme", "hex"), Protocol: ProtocolHex, Token: "pm_good"})
	if result.Outcome != ProbeUnexpected || result.StatusCode != http.StatusFound {
		t.Fatalf("result = %#v", result)
	}
}

func TestHealthyMixProjectPassesAndReportsTheFingerprint(t *testing.T) {
	dir := writeFixture(t, map[string]string{"mix.exs": mixProjectWith(`trusted_mirror_url: "` + fixtureHexURL + `", api_url: "` + fixtureHexURL + `/api"`)})
	prober := &fakeProber{results: map[ArtifactProtocol]ProbeResult{ProtocolHex: {Outcome: ProbeAccepted, StatusCode: 200, Fingerprint: fixtureHexFingerprint}}}
	report := runDoctor(t, Config{Dir: dir}, map[string]string{"MAZE_TOKEN": "pm_live_secret"}, prober)
	if report.Status != StatusPass || len(report.Feeds) != 1 || report.Feeds[0].Protocol != ProtocolHex {
		t.Fatalf("status = %q, feeds = %#v, checks %v", report.Status, report.Feeds, codes(report))
	}
	if len(prober.requests) != 1 || prober.requests[0].Protocol != ProtocolHex {
		t.Fatalf("requests = %#v", prober.requests)
	}
	requireSummary(t, requireCode(t, report, "read_token_ready", StatusPass), fixtureHexFingerprint, fixtureHexURL+"/public_key")
}

func TestRefusedProbeDoesNotSayWhich(t *testing.T) {
	for protocol, files := range map[ArtifactProtocol]map[string]string{
		ProtocolNpm:  {".npmrc": "registry=" + fixtureFeedBaseURL + "\n"},
		ProtocolPyPI: {"requirements.txt": "--index-url " + fixtureSimpleURL + "\n"},
		ProtocolHex:  {"mix.exs": mixProjectWith(`trusted_mirror_url: "` + fixtureHexURL + `"`)},
	} {
		prober := &fakeProber{results: map[ArtifactProtocol]ProbeResult{protocol: {Outcome: ProbeTokenRejected, StatusCode: 401}}}
		report := runDoctor(t, Config{Dir: writeFixture(t, files)}, map[string]string{"MAZE_TOKEN": "pm_live_secret"}, prober)
		rejected := requireCode(t, report, "read_token_rejected", StatusFail)
		requireSummary(t, rejected, "Either the Token cannot read that Feed", "or no such Feed exists")
		if !strings.HasPrefix(rejected.Remediation, "Check the Organization and Feed names first.") {
			t.Fatalf("%s remediation = %q", protocol, rejected.Remediation)
		}
		forbidCode(t, report, "feed_not_found")
		requireNotChecked(t, report, "token_rejection_reason", "or a Feed that does not exist")
	}
}

func TestExplicitFeedCountsAsHexOnlyWhenAccepted(t *testing.T) {
	missing := ProbeResult{Outcome: ProbeFeedNotFound, StatusCode: 404}
	for name, test := range map[string]struct {
		hex  ProbeResult
		code string
	}{
		"accepted": {ProbeResult{Outcome: ProbeAccepted, StatusCode: 200}, "read_token_ready"},
		"refused":  {ProbeResult{Outcome: ProbeTokenRejected, StatusCode: 401}, "feed_not_found"},
		"paused":   {ProbeResult{Outcome: ProbeTokenPaused, StatusCode: 403, Reason: "Sign in."}, "read_token_paused"},
	} {
		prober := &fakeProber{results: map[ArtifactProtocol]ProbeResult{ProtocolNpm: missing, ProtocolPyPI: missing, ProtocolNuGet: missing, ProtocolMaven: missing, ProtocolHex: test.hex}}
		report := runDoctor(t, Config{Dir: writeFixture(t, nil), Feed: "acme/hex"}, map[string]string{"MAZE_TOKEN": "pm_live_secret"}, prober)
		if got := codes(report); !strings.Contains(strings.Join(got, " "), test.code) {
			t.Fatalf("%s: checks = %v", name, got)
		}
	}
}

func TestMixSettingsAreReadOnlyFromLiteralCode(t *testing.T) {
	report := offlineHexReport(t, map[string]string{"mix.exs": `defmodule Demo.MixProject do
  # hex: [trusted_mirror_url: "` + fixtureHexURL + `"]
  @moduledoc """
  hex: [api_key: "in-the-docs"]
  """
  @sigil ~s(hex: [api_key: "in-a-sigil"])
  def project, do: [app: :demo, aliases: [hex: ["deps.get"]], hex: [
    mirror_url: System.get_env("MIRROR"),
    api_url: "https://#{host()}/api",
    unsafe_registry: false
  ]]
end
`}, nil)
	if report.Status != StatusNotSetUp || len(report.Checks) != 0 || len(report.Configuration) != 0 {
		t.Fatalf("report = %v %#v", codes(report), report.Configuration)
	}
	requireNotChecked(t, report, "hex_dynamic_config", "hex.mirror_url from code")
	requireNotChecked(t, report, "hex_dynamic_config", "hex.api_url from code")
}

func TestMixLockNamesRepositoriesWithoutAConclusion(t *testing.T) {
	report := offlineHexReport(t, map[string]string{
		"mix.exs": "defmodule Demo.MixProject do\n  def project, do: [app: :demo]\nend\n",
		"mix.lock": `%{
  "plug": {:hex, :plug, "1.0.0", "aa", [:mix], [{:mime, "~> 1.0", [hex: :mime, repo: "nested", optional: false]}], "hexpm", "bb"},
  "own": {:hex, :own, "1.0.0", "aa", [:mix], [], "acme", "bb"},
  "git": {:git, "https://example.test/x.git", "abc", []},
}
`,
	}, nil)
	if report.Status != StatusNotSetUp || len(report.Checks) != 0 {
		t.Fatalf("checks = %v", codes(report))
	}
	requireNotChecked(t, report, "hex_package_origin", "mix.lock names repositories (acme, hexpm), not their URLs. A mirror setting keeps the name hexpm.")
	requireNotChecked(t, report, "hex_user_config", "were not read")
}

func TestUmbrellaAppsAreReadAsSeparateProjects(t *testing.T) {
	files := map[string]string{
		"mix.exs":           `defmodule U do def project, do: [apps_path: "apps", hex: [trusted_mirror_url: "` + fixtureHexURL + `"]] end`,
		"apps/web/mix.exs":  `defmodule W do def project, do: [app: :web, hex: [api_key: "abc-literal"]] end`,
		"apps/core/mix.exs": `defmodule C do def project, do: [app: :core, hex: [mirror_url: "` + fixtureHexURL + `"]] end`,
	}
	root := writeFixture(t, files)
	report := runDoctor(t, Config{Dir: root, Offline: true}, nil, &fakeProber{})
	if got := requireCode(t, report, "client_config_contains_credentials", StatusWarning); got.Source != "apps/web/mix.exs" {
		t.Fatalf("credential source = %q", got.Source)
	}
	if got := requireCode(t, report, "client_config_incomplete", StatusFail); got.Source != "apps/core/mix.exs" {
		t.Fatalf("mirror source = %q", got.Source)
	}
	child := runDoctor(t, Config{Dir: filepath.Join(root, "apps", "web"), Offline: true}, nil, &fakeProber{})
	if len(child.Feeds) != 1 || child.Feeds[0].Sources[0] != "mix.exs" {
		t.Fatalf("feeds from an app directory = %#v", child.Feeds)
	}
}

func TestHexEnvironmentPrecedence(t *testing.T) {
	const other = "https://mirror.example.test"
	const keyedHexpm = `{hex, [{repos, replace, [#{name => <<"hexpm">>, repo_public_key => <<"KEY">>}]}]}.`
	mix := map[string]string{"mix.exs": "defmodule D do def project, do: [app: :d] end"}
	for name, test := range map[string]struct {
		files map[string]string
		env   map[string]string
		want  string // code:status, or "" for no finding
	}{
		"trusted mirror":                         {mix, map[string]string{"HEX_TRUSTED_MIRROR_URL": fixtureHexURL}, ""},
		"short trusted name":                     {mix, map[string]string{"HEX_TRUSTED_MIRROR": fixtureHexURL}, ""},
		"a plain mirror beside a trusted one":    {mix, map[string]string{"HEX_TRUSTED_MIRROR_URL": fixtureHexURL, "HEX_MIRROR": other}, ""},
		"plain mirror gets no Token":             {mix, map[string]string{"HEX_MIRROR": fixtureHexURL}, "client_config_incomplete:fail"},
		"trusted mirror hides the Feed":          {mix, map[string]string{"HEX_TRUSTED_MIRROR_URL": other, "HEX_MIRROR": fixtureHexURL}, "registry_route_bypasses_packagemaze:fail"},
		"environment overrides mix.exs":          {map[string]string{"mix.exs": mixProjectWith(`trusted_mirror_url: "` + fixtureHexURL + `"`)}, map[string]string{"HEX_TRUSTED_MIRROR_URL": other}, "registry_route_bypasses_packagemaze:fail"},
		"mix.exs trusted beats plain variable":   {map[string]string{"mix.exs": mixProjectWith(`trusted_mirror_url: "` + fixtureHexURL + `"`)}, map[string]string{"HEX_MIRROR": other}, ""},
		"trailing slash":                         {mix, map[string]string{"HEX_TRUSTED_MIRROR_URL": fixtureHexURL + "/"}, "client_config_wrong_registry:warning"},
		"wrong path":                             {mix, map[string]string{"HEX_TRUSTED_MIRROR_URL": fixtureHexURL + "/api"}, "client_config_wrong_registry:fail"},
		"API URL without /api":                   {mix, map[string]string{"HEX_TRUSTED_MIRROR_URL": fixtureHexURL, "HEX_API_URL": fixtureHexURL}, "client_config_wrong_registry:fail"},
		"API URL of another Feed":                {mix, map[string]string{"HEX_TRUSTED_MIRROR_URL": fixtureHexURL, "HEX_API_URL": "https://pkg.packagemaze.com/acme/other/api"}, "multiple_feeds_configured:warning"},
		"key exchanged at hex.pm":                {mix, map[string]string{"HEX_TRUSTED_MIRROR_URL": fixtureHexURL, "HEX_REPOS_KEY": "pm_env"}, "client_config_incomplete:warning"},
		"key exchanged at the Feed":              {mix, map[string]string{"HEX_TRUSTED_MIRROR_URL": fixtureHexURL, "HEX_REPOS_KEY": "pm_env", "HEX_API_URL": fixtureHexURL + "/api"}, ""},
		"Rebar3 does not exchange the key":       {map[string]string{"rebar.config": keyedHexpm}, map[string]string{"HEX_TRUSTED_MIRROR_URL": fixtureHexURL, "HEX_REPOS_KEY": "pm_env"}, ""},
		"unsafe registry":                        {mix, map[string]string{"HEX_UNSAFE_REGISTRY": "1"}, "registry_verification_disabled:warning"},
		"no origin check":                        {mix, map[string]string{"HEX_NO_VERIFY_REPO_ORIGIN": "true"}, "registry_verification_disabled:warning"},
		"unsafe registry off":                    {mix, map[string]string{"HEX_UNSAFE_REGISTRY": "0"}, ""},
		"unsafe registry value Hex ignores":      {mix, map[string]string{"HEX_UNSAFE_REGISTRY": "yes"}, ""},
		"TRUE turns it on for Mix":               {mix, map[string]string{"HEX_UNSAFE_REGISTRY": "TRUE"}, "registry_verification_disabled:warning"},
		"TRUE means nothing to Rebar3":           {map[string]string{"rebar.config": "{deps, []}."}, map[string]string{"HEX_UNSAFE_REGISTRY": "TRUE"}, ""},
		"a key in the environment is no finding": {mix, map[string]string{"HEX_API_KEY": "literal"}, ""},
		"not a Hex project":                      {map[string]string{"package.json": "{}"}, map[string]string{"HEX_UNSAFE_REGISTRY": "1", "HEX_MIRROR": fixtureHexURL}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			env := map[string]string{"MAZE_TOKEN": "pm_live_secret"}
			for key, value := range test.env {
				env[key] = value
			}
			var findings []string
			for _, item := range offlineHexReport(t, test.files, env).Checks {
				if item.Status != StatusPass {
					findings = append(findings, item.Code+":"+string(item.Status))
				}
			}
			if got := strings.Join(findings, " "); got != test.want {
				t.Fatalf("findings = %q, want %q", got, test.want)
			}
		})
	}
}

func TestHexReposKeyStandsInForATokenOnlyForHexFeeds(t *testing.T) {
	env := map[string]string{"HEX_REPOS_KEY": "pm_env"}
	hex := offlineHexReport(t, map[string]string{"mix.exs": mixProjectWith(`trusted_mirror_url: "` + fixtureHexURL + `"`)}, env)
	requireCode(t, hex, "client_credential_present", StatusPass)
	npm := offlineHexReport(t, map[string]string{".npmrc": "registry=" + fixtureFeedBaseURL + "\n"}, env)
	requireCode(t, npm, "token_env_missing", StatusFail)
}

func TestRebarConfigRepositories(t *testing.T) {
	repo := `#{name => <<"packagemaze">>, repo_url => <<"` + fixtureHexURL + `/repos/packagemaze">>, api_url => <<"` + fixtureHexURL + `/api/repos/packagemaze">>, repo_public_key => <<"KEY">>}`
	for name, test := range map[string]struct {
		config string
		want   string
	}{
		"only repository":        {`{hex, [{repos, replace, [` + repo + `]}]}.`, "client_config_ready:pass"},
		"default repository":     {`{hex, [{repos, [` + repo + `]}]}.`, "registry_route_bypasses_packagemaze:warning client_config_ready:pass"},
		"another repository":     {`{hex, [{repos, replace, [` + repo + `, #{name => <<"x">>, repo_url => <<"https://x.example.test">>}]}]}.`, "registry_route_bypasses_packagemaze:warning client_config_ready:pass"},
		"hexpm URL is ignored":   {`{hex, [{repos, [#{name => <<"hexpm">>, repo_url => <<"` + fixtureHexURL + `">>}]}]}.`, "registry_route_bypasses_packagemaze:fail"},
		"CDN with a key":         {`{rebar_packages_cdn, "` + fixtureHexURL + `"}. {hex, [{repos, replace, [#{name => <<"hexpm">>, repo_public_key => <<"KEY">>}]}]}.`, "client_config_ready:pass"},
		"CDN, root keys cleared": {`{rebar_packages_cdn, "` + fixtureHexURL + `"}. {hex, [{repos, [#{name => <<"hexpm">>, repo_public_key => <<"KEY">>, repo_root_keys => undefined}]}]}.`, "client_config_ready:pass"},
		"CDN without a key":      {`{rebar_packages_cdn, "` + fixtureHexURL + `"}.`, "client_config_incomplete:warning"},
		"CDN, key not replacing": {`{rebar_packages_cdn, "` + fixtureHexURL + `"}. {hex, [{repos, [#{name => <<"hexpm">>, repo_public_key => <<"KEY">>}]}]}.`, "client_config_incomplete:warning"},
		"named without a key":    {`{hex, [{repos, replace, [#{name => <<"acme">>, repo_url => <<"` + fixtureHexURL + `/repos/acme">>}]}]}.`, "client_config_incomplete:warning"},
		"own name at the root":   {`{hex, [{repos, replace, [#{name => <<"acme">>, repo_url => <<"` + fixtureHexURL + `">>, repo_public_key => <<"KEY">>}]}]}.`, "client_config_wrong_registry:fail"},
		"literal Token":          {`{hex, [{repos, replace, [#{name => <<"a">>, repo_url => <<"` + fixtureHexURL + `/repos/a">>, repo_public_key => <<"KEY">>, repo_key => <<"pm_rebar_secret">>}]}]}.`, "client_config_contains_literal_token:fail client_config_ready:pass"},
		"verification off":       {`{hex, [{repos, replace, [#{name => <<"a">>, repo_url => <<"` + fixtureHexURL + `/repos/a">>, repo_public_key => <<"KEY">>, repo_verify => false}]}]}.`, "registry_verification_disabled:warning client_config_ready:pass"},
		"comments and literals":  {"%% {hex, [{repos, [bad]}]}.\n{erl_opts, [{d, 'X', 16#FF}, {c, $\\n}, -1.5]}.\n{hex, [{doc, ex_doc}]}.", ""},
	} {
		t.Run(name, func(t *testing.T) {
			report := offlineHexReport(t, map[string]string{"rebar.config": test.config}, map[string]string{"MAZE_TOKEN": "pm_live_secret"})
			var got []string
			for _, code := range codes(report) {
				if code != "token_env_present:pass" {
					got = append(got, code)
				}
			}
			if strings.Join(got, " ") != test.want {
				t.Fatalf("checks = %v, want %q", got, test.want)
			}
		})
	}
}

func TestUnreadableRebarConfigIsNotDetermined(t *testing.T) {
	report := offlineHexReport(t, map[string]string{
		"rebar.config":        `{hex, [{repos, [begin os:getenv("X") end]}]}.`,
		"rebar.config.script": "CONFIG.",
		"rebar.lock":          "[].",
	}, nil)
	if len(report.Checks) != 0 {
		t.Fatalf("checks = %v", codes(report))
	}
	requireNotChecked(t, report, "hex_dynamic_config", "could not be read as Erlang terms")
	requireNotChecked(t, report, "hex_dynamic_config", "rebar.config.script is Erlang code")
	requireNotChecked(t, report, "hex_package_origin", "rebar.lock names no repository")
}

func TestErlangBinarySegmentsJoin(t *testing.T) {
	terms, err := parseErlangTerms("<<\"line 1\\n\",\n  \"line \" \"2\"/utf8>>. <<>>.")
	if err != nil || len(terms) != 2 || terms[0] != "line 1\nline 2" || terms[1] != "" {
		t.Fatalf("terms = %#v, %v", terms, err)
	}
}

func TestErlangTermsStayBounded(t *testing.T) {
	for _, text := range []string{strings.Repeat("[", 100000), `{a, "open`, `<<"x"`, `<<"x",>>.`, `<<1, 2>>.`, `{a} b.`, `#{a => }.`, `$`, `$\`} {
		if _, err := parseErlangTerms(text); err == nil {
			t.Fatalf("%.20q parsed", text)
		}
	}
	for _, text := range []string{`"#{`, `~s(`, `'''`, `?`, `:"`, `hex: [`, `def hex do`} {
		readMixProject(projectFile{path: "mix.exs", content: text})
	}
}

func TestHexWorkflowKeysAndSwitches(t *testing.T) {
	const literal = "literal-key-9081"
	dir := writeFixture(t, map[string]string{".github/workflows/ci.yml": `on: push
env:
  HEX_TRUSTED_MIRROR_URL: ` + fixtureHexURL + `
jobs:
  good:
    env:
      HEX_API_KEY: ${{ secrets.HEX_API_KEY }}
      HEX_REPOS_KEY: ${{ steps.token.outputs.token }}
      HEX_API_URL: ` + fixtureHexURL + `/api
    steps:
      - uses: packagemaze/setup-maze@v0
        with:
          feed: acme/hex
      - uses: erlef/setup-beam@v1
      - run: npm ci && mix deps.get
      - run: export HEX_API_KEY="$OTHER" && mix hex.publish --yes
  bad:
    steps:
      - run: mix deps.get
        env:
          HEX_API_KEY: ` + literal + `
          HEX_REPOS_KEY: ${{ secrets.KEY }}
          HEX_NO_VERIFY_REPO_ORIGIN: 1
      - run: |
          mix hex.repo add packagemaze ` + fixtureHexURL + `/repos/packagemaze \
            --auth-key pm_workflow_secret
          HEX_REPOS_KEY=` + literal + ` rebar3 get-deps
`})
	report := runDoctor(t, Config{Dir: dir, Offline: true}, map[string]string{"MAZE_TOKEN": "pm_live_secret"}, &fakeProber{})
	for _, item := range report.Checks {
		if strings.Contains(item.Summary, "job good") && item.Status != StatusPass {
			t.Fatalf("the correct job was flagged: %#v", item)
		}
	}
	requireSummary(t, requireCode(t, report, "client_config_contains_credentials", StatusWarning), "HEX_API_KEY in job bad")
	requireSummary(t, requireCode(t, report, "client_config_contains_literal_token", StatusFail), "mix hex.repo --auth-key in job bad")
	requireSummary(t, requireCode(t, report, "registry_verification_disabled", StatusWarning), "HEX_NO_VERIFY_REPO_ORIGIN in job bad")
	exchange := false
	for _, item := range report.Checks {
		exchange = exchange || item.Code == "client_config_incomplete" && strings.Contains(item.Summary, "to hex.pm")
	}
	if !exchange {
		t.Fatalf("the key exchange at hex.pm was not reported: %v", codes(report))
	}
	forbidCode(t, report, "feed_protocol_conflict")
	if len(report.Feeds) != 1 || report.Feeds[0].Protocol != ProtocolHex {
		t.Fatalf("feeds = %#v", report.Feeds)
	}
	for _, format := range []Format{FormatMarkdown, FormatJSON} {
		var out bytes.Buffer
		if err := Write(report, format, &out, "pm_live_secret"); err != nil {
			t.Fatal(err)
		}
		for _, secret := range []string{literal, "pm_workflow_secret", "pm_live_secret"} {
			if strings.Contains(out.String(), secret) {
				t.Fatalf("%s output leaked %s", format, secret)
			}
		}
	}
}

func TestSetupMazeKeepsTheProtocolAnNpmClientNames(t *testing.T) {
	report := offlineHexReport(t, map[string]string{
		".npmrc": "registry=" + fixtureFeedBaseURL + "\n",
		".github/workflows/ci.yml": `jobs:
  assets:
    permissions: write-all
    steps:
      - uses: packagemaze/setup-maze@v0
        with:
          feed: acme/npm
      - run: mix assets.deploy
`,
	}, map[string]string{"MAZE_TOKEN": "pm_live_secret"})
	if report.Status != StatusPass || report.Feeds[0].Protocol != ProtocolNpm {
		t.Fatalf("status = %q, feeds = %#v, checks = %v", report.Status, report.Feeds, codes(report))
	}
}

func TestHexRepositoryNamesMatchWhatTheURLSigns(t *testing.T) {
	const wrong, slash = "client_config_wrong_registry:fail", "client_config_wrong_registry:warning"
	const add, exchange = "client_config_incomplete:warning", "client_config_incomplete:warning"
	for name, test := range map[string]struct {
		command string
		want    string
	}{
		"root as hexpm":             {"mix hex.repo set hexpm --url URL --public-key k.pem --auth-key $T --no-oauth-exchange", ""},
		"option order":              {"mix hex.repo set --no-oauth-exchange hexpm --public-key=k.pem --auth-key=$T --url=URL", ""},
		"root as hexpm, exchanging": {"mix hex.repo set hexpm --url URL --public-key k.pem --auth-key $T", exchange},
		"root without a key":        {"mix hex.repo set hexpm --url URL --no-oauth-exchange", add},
		"root added with a key":     {"mix hex.repo add hexpm URL --fetch-public-key SHA256:x --auth-key $T --no-oauth-exchange", ""},
		"Rebar3 ignores hexpm":      {"rebar3 hex repo add hexpm URL --fetch-public-key SHA256:x", "registry_route_bypasses_packagemaze:fail"},
		"named":                     {"mix hex.repo add acme URL/repos/acme --auth-key $T --fetch-public-key SHA256:x", ""},
		"named without a key":       {"mix hex.repo add acme URL/repos/acme", add},
		"root under another name":   {"mix hex.repo add acme URL --fetch-public-key SHA256:x", wrong},
		"another name in the URL":   {"rebar3 hex repo add acme URL/repos/other --fetch-public-key SHA256:x", wrong},
		"named as hexpm":            {"mix hex.repo set hexpm --url URL/repos/acme --public-key k.pem", wrong},
		"trailing slash":            {"mix hex.repo add acme URL/repos/acme/ --public-key k.pem", slash},
		"no such path":              {"mix hex.repo add acme URL/repos/a/b --public-key k.pem", wrong},
	} {
		t.Run(name, func(t *testing.T) {
			report := offlineHexReport(t, map[string]string{".github/workflows/ci.yml": "jobs:\n  a:\n    steps:\n      - run: " + strings.ReplaceAll(test.command, "URL", fixtureHexURL) + "\n"}, map[string]string{"MAZE_TOKEN": "pm_live_secret"})
			var findings []string
			for _, item := range report.Checks {
				if item.Status != StatusPass {
					findings = append(findings, item.Code+":"+string(item.Status))
				}
			}
			if got := strings.Join(findings, " "); got != test.want {
				t.Fatalf("findings = %q, want %q", got, test.want)
			}
		})
	}
	api := offlineHexReport(t, map[string]string{"mix.exs": mixProjectWith(`trusted_mirror_url: "` + fixtureHexURL + `", api_url: "` + fixtureHexURL + `/api/repos/acme"`)}, nil)
	forbidCode(t, api, "client_config_wrong_registry")
}

func TestMixMirrorSaysTheKeyWasNotDetermined(t *testing.T) {
	report := offlineHexReport(t, map[string]string{"mix.exs": mixProjectWith(`trusted_mirror_url: "` + fixtureHexURL + `"`)}, map[string]string{"MAZE_TOKEN": "pm_live_secret"})
	forbidCode(t, report, "client_config_ready")
	requireNotChecked(t, report, "hex_public_key", "That configuration was not read")
	if report.Status != StatusPass || !strings.Contains(report.NextStep, "not determined") || strings.Contains(report.NextStep, "healthy") {
		t.Fatalf("status = %q, next step = %q", report.Status, report.NextStep)
	}
	if strings.Contains(report.NextStep, "--auth-key") {
		t.Fatalf("next step prints a key: %q", report.NextStep)
	}
}

func TestTrustedMirrorNeedsARebar3Key(t *testing.T) {
	env := map[string]string{"HEX_TRUSTED_MIRROR_URL": fixtureHexURL, "MAZE_TOKEN": "pm_live_secret"}
	requireSummary(t, requireCode(t, offlineHexReport(t, map[string]string{"rebar.config": "{deps, []}."}, env), "client_config_incomplete", StatusWarning), "Hex.pm's keys", "unless user-level configuration holds the Feed's key")
	unknown := offlineHexReport(t, map[string]string{"rebar.config": "{deps, []}.", "rebar.config.script": "CONFIG."}, env)
	forbidCode(t, unknown, "client_config_incomplete")
	forbidCode(t, unknown, "client_config_ready")
}

func TestAuthExecVariablesLeaveTheKeyOpen(t *testing.T) {
	feedURL, err := url.Parse(fixtureHexURL)
	if err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"MAZE_TOKEN": "pm_live_secret"}
	for _, variable := range hexrepo.Variables(feedURL, "pm_live_secret") {
		env[variable.Name] = variable.Value
	}
	rebar := offlineHexReport(t, map[string]string{"rebar.config": "{deps, []}."}, env)
	if rebar.Failed() || len(rebar.Checks) != 2 {
		t.Fatalf("checks = %v", codes(rebar))
	}
	requireSummary(t, requireCode(t, rebar, "client_config_incomplete", StatusWarning), "unless user-level configuration holds the Feed's key")
	mix := offlineHexReport(t, map[string]string{"mix.exs": "defmodule D do def project, do: [app: :d] end"}, env)
	if mix.Status != StatusPass {
		t.Fatalf("checks = %v", codes(mix))
	}
	requireNotChecked(t, mix, "hex_public_key", "That configuration was not read")
}

func TestHexHeadlineNamesWhatItFound(t *testing.T) {
	render := func(report Report) string {
		var out bytes.Buffer
		if err := Write(report, FormatMarkdown, &out); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	ignored := render(offlineHexReport(t, map[string]string{"rebar.config": `{hex, [{repos, [#{name => <<"hexpm">>, repo_url => <<"` + fixtureHexURL + `">>}]}]}.`}, nil))
	if strings.Contains(ignored, "()") || strings.Contains(ignored, "No package-client configuration") || !strings.Contains(ignored, "configured (acme/hex)") {
		t.Fatalf("report:\n%s", ignored)
	}
	noFeed := render(offlineHexReport(t, map[string]string{"mix.exs": mixProjectWith(`api_key: "pm_mix_secret"`)}, nil))
	if strings.Contains(noFeed, "()") || !strings.Contains(noFeed, "no PackageMaze Feed is in effect; 1 check failed") {
		t.Fatalf("report:\n%s", noFeed)
	}
}

func TestHexAdviceNamesOnlyWorkingSetups(t *testing.T) {
	hint := tokenWiringHint(ProtocolHex)
	if !strings.Contains(hint, "hex.repo add <name> https://<host>/<organization>/<feed>/repos/<name> --fetch-public-key") {
		t.Fatalf("hint = %q", hint)
	}
	report := offlineHexReport(t, map[string]string{"rebar.config": `{hex, [{repos, [#{name => <<"hexpm">>, repo_url => <<"` + fixtureHexURL + `">>}]}]}.`}, nil)
	if got := requireCode(t, report, "registry_route_bypasses_packagemaze", StatusFail).Remediation; !strings.Contains(got, fixtureHexURL+"/repos/<name>") || !strings.Contains(got, "repo_public_key") {
		t.Fatalf("remediation = %q", got)
	}
	exchange := offlineHexReport(t, map[string]string{"mix.exs": mixProjectWith(`trusted_mirror_url: "` + fixtureHexURL + `"`)}, map[string]string{"HEX_REPOS_KEY": "pm_env"})
	if got := requireCode(t, exchange, "client_config_incomplete", StatusWarning).Remediation; !strings.Contains(got, "--no-oauth-exchange") || strings.Contains(got, "HEX_API_URL") {
		t.Fatalf("remediation = %q", got)
	}
}

// With no client file to say so, only the answers tell that a Feed is a Hex
// Feed: it has no npm address and refuses a PyPI client whatever the Token.
func TestExplicitHexFeedIsAskedAsAHexClientAfterAPyPIRefusal(t *testing.T) {
	var asked []string
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		asked = append(asked, request.URL.Path)
		switch {
		case request.URL.Path == "/acme/hex/-/whoami":
			writer.WriteHeader(http.StatusNotFound)
		case request.URL.Path == "/acme/hex/public_key" && request.Header.Get("Authorization") == "pm_good":
			_, _ = writer.Write([]byte(fixtureHexPublicKey))
		default:
			writer.WriteHeader(http.StatusUnauthorized)
		}
	}))
	defer server.Close()
	for _, test := range []struct {
		token  string
		code   string
		status Status
		said   string
	}{
		{"pm_good", "read_token_ready", StatusPass, "/acme/hex/public_key answered HTTP 200"},
		{"pm_bad", "read_token_rejected", StatusFail, "HTTP 401 from " + server.URL + "/acme/hex/simple/"},
	} {
		asked = nil
		config := Config{Dir: writeFixture(t, nil), Feed: "acme/hex", PackageClientURL: server.URL, AllowInsecureLocalhost: true}
		report, _, err := Run(context.Background(), config, Dependencies{Env: mapEnv(map[string]string{"MAZE_TOKEN": test.token}), Prober: NewHTTPProber(server.Client(), true)})
		if err != nil {
			t.Fatal(err)
		}
		if found := requireCode(t, report, test.code, test.status); !strings.Contains(found.Summary, test.said) {
			t.Errorf("%s: %s", test.token, found.Summary)
		}
		if got := strings.Join(asked, " "); got != "/acme/hex/-/whoami /acme/hex/simple/ /acme/hex/public_key" {
			t.Errorf("%s: asked %s", test.token, got)
		}
	}
}
