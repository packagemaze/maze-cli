package doctor

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

const (
	nugetFeedSource  = `<add key="packagemaze" value="https://pkg.packagemaze.com/acme/dotnet/v3/index.json" />`
	nugetOrgSource   = `<add key="nuget.org" value="https://api.nuget.org/v3/index.json" />`
	nugetFeedMapping = `<packageSourceMapping><packageSource key="packagemaze"><package pattern="*" /></packageSource></packageSourceMapping>`
	clearedFeed      = `<packageSources><clear />` + nugetFeedSource + `</packageSources>`
)

func nugetConfigFile(sections string) string {
	return `<?xml version="1.0" encoding="utf-8"?><configuration>` + sections + `</configuration>`
}

func offlineNuGetReport(t *testing.T, files map[string]string) Report {
	t.Helper()
	return runDoctor(t, Config{Dir: writeFixture(t, files), Offline: true}, map[string]string{"MAZE_TOKEN": "pm_live_secret"}, &fakeProber{})
}

func problemCodes(report Report) []string {
	var result []string
	for _, item := range report.Checks {
		if item.Status != StatusPass {
			result = append(result, item.Code+":"+string(item.Status))
		}
	}
	return result
}

func TestNuGetConfigFindings(t *testing.T) {
	const bypass = "registry_route_bypasses_packagemaze:warning"
	for _, test := range []struct {
		name    string
		config  string
		want    []string
		summary string
	}{
		{"cleared sources", clearedFeed, nil, ""},
		{"mapped without clear", `<packageSources>` + nugetFeedSource + `</packageSources>` + nugetFeedMapping, nil, ""},
		{"neither", `<packageSources>` + nugetFeedSource + `</packageSources>`, []string{bypass}, "NuGet.Config names Feed acme/dotnet, but neither clears"},
		{"second source", `<packageSources><clear />` + nugetFeedSource + nugetOrgSource + `</packageSources>`, []string{bypass}, "lists source nuget.org at api.nuget.org next to Feed acme/dotnet"},
		{"second source without a mapping", `<packageSources><clear />` + nugetFeedSource + nugetOrgSource + `</packageSources>` + nugetFeedMapping, nil, ""},
		{"second source with a mapping", `<packageSources><clear />` + nugetFeedSource + nugetOrgSource + `</packageSources><packageSourceMapping><packageSource key="packagemaze"><package pattern="*" /></packageSource><packageSource key="NuGet.org"><package pattern="Serilog.*" /></packageSource></packageSourceMapping>`, []string{bypass}, "maps Serilog.* to source nuget.org"},
		{"second source disabled", `<packageSources><clear />` + nugetFeedSource + nugetOrgSource + `</packageSources><disabledPackageSources><add key="nuget.org" value="true" /></disabledPackageSources>`, nil, ""},
		{"local folder source", `<packageSources><clear />` + nugetFeedSource + `<add key="local" value="./packages" /></packageSources>`, nil, ""},
		{"Feed disabled", clearedFeed + `<disabledPackageSources><add key="packagemaze" value="true" /></disabledPackageSources>`, []string{"client_config_incomplete:warning"}, "disabledPackageSources turns it off"},
		{"Feed not mapped", clearedFeed + `<packageSourceMapping><packageSource key="other"><package pattern="*" /></packageSource></packageSourceMapping>`, []string{"client_config_incomplete:warning"}, "gives it no package"},
		{"Feed Base URL", `<packageSources><clear /><add key="packagemaze" value="https://pkg.packagemaze.com/acme/dotnet/" /></packageSources>`, []string{"client_config_wrong_registry:fail"}, "the Feed's service index"},
		{"plain http", `<packageSources><clear /><add key="packagemaze" value="http://pkg.packagemaze.com/acme/dotnet/v3/index.json" /></packageSources>`, []string{"client_config_wrong_registry:fail"}, "over https only"},
		{"insecure connections", `<packageSources><clear /><add key="packagemaze" value="https://pkg.packagemaze.com/acme/dotnet/v3/index.json" allowInsecureConnections="True" /></packageSources>`, []string{"insecure_connection_allowed:warning"}, "accepts a plain http address"},
		{"certificate check off for the Feed", `<packageSources><clear /><add key="packagemaze" value="https://pkg.packagemaze.com/acme/dotnet/v3/index.json" disableTLSCertificateValidation="true" /></packageSources>`, []string{"insecure_connection_allowed:fail"}, "could send the Token to another server"},
		{"certificate check off elsewhere", `<packageSources><clear />` + nugetFeedSource + `<add key="lab" value="https://lab.example/v3/index.json" disableTLSCertificateValidation="true" /></packageSources>`, []string{"insecure_connection_allowed:warning", bypass}, "could take packages from another server"},
		{"signatures required", `<config><add key="signatureValidationMode" value="require" /></config>` + clearedFeed, []string{"signature_validation_blocks_packages:warning"}, "refuses every unsigned package"},
		{"signatures accepted", `<config><add key="signatureValidationMode" value="accept" /></config>` + clearedFeed, nil, ""},
		{"Token in the file", clearedFeed + `<packageSourceCredentials><packagemaze><add key="Username" value="__token__" /><add key="ClearTextPassword" value="pm_abc123" /></packagemaze></packageSourceCredentials>`, []string{"client_config_contains_literal_token:fail"}, "packageSourceCredentials.packagemaze.ClearTextPassword"},
		{"password in the file", clearedFeed + `<packageSourceCredentials><packagemaze><add key="Password" value="AQAA" /></packagemaze></packageSourceCredentials>`, []string{"client_config_contains_credentials:warning"}, "packagemaze.Password"},
		{"Token from the environment", clearedFeed + `<packageSourceCredentials><packagemaze><add key="ClearTextPassword" value="%MAZE_TOKEN%" /></packagemaze></packageSourceCredentials>`, nil, ""},
		{"Token beside a reference", clearedFeed + `<packageSourceCredentials><packagemaze><add key="ClearTextPassword" value="pm_abc%X%" /></packagemaze></packageSourceCredentials>`, []string{"client_config_contains_literal_token:fail"}, "ClearTextPassword"},
		{"API key", clearedFeed + `<apikeys><add key="https://www.nuget.org" value="AQAA" /></apikeys>`, []string{"client_config_contains_credentials:warning"}, "apikeys.https://www.nuget.org"},
	} {
		t.Run(test.name, func(t *testing.T) {
			report := offlineNuGetReport(t, map[string]string{"NuGet.Config": nugetConfigFile(test.config)})
			if got := problemCodes(report); !slices.Equal(got, test.want) {
				t.Fatalf("problems = %v, want %v", got, test.want)
			}
			if test.summary != "" && !slices.ContainsFunc(report.Checks, func(item Check) bool { return strings.Contains(item.Summary, test.summary) }) {
				t.Fatalf("no summary contains %q: %#v", test.summary, report.Checks)
			}
			if len(report.Feeds) != 1 || report.Feeds[0].Slug() != "acme/dotnet" || report.Feeds[0].Protocol != ProtocolNuGet {
				t.Fatalf("Feeds = %#v", report.Feeds)
			}
			var rendered bytes.Buffer
			if err := Write(report, FormatMarkdown, &rendered); err != nil || strings.Contains(rendered.String(), "pm_abc") {
				t.Fatalf("err = %v, report = %s", err, rendered.String())
			}
		})
	}
}

func TestNuGetConfigFilesMergeFromTheRepositoryRootDown(t *testing.T) {
	root := nugetConfigFile(`<packageSources><clear />` + nugetOrgSource + `</packageSources>`)
	nested := func(sources string) Report {
		dir := writeFixture(t, map[string]string{"nuget.config": root, "src/app/NuGet.Config": nugetConfigFile(`<packageSources>` + sources + `</packageSources>`)})
		return runDoctor(t, Config{Dir: dir + "/src/app", Offline: true}, nil, &fakeProber{})
	}
	inherited := requireCode(t, nested(nugetFeedSource), "registry_route_bypasses_packagemaze", StatusWarning)
	if inherited.Source != "nuget.config" {
		t.Fatalf("source = %q, want the root file", inherited.Source)
	}
	forbidCode(t, nested(`<clear />`+nugetFeedSource), "registry_route_bypasses_packagemaze")
}

func TestNuGetConfigInAnotherSpellingIsReadWithANote(t *testing.T) {
	report := offlineNuGetReport(t, map[string]string{"Nuget.Config": nugetConfigFile(clearedFeed)})
	requireCode(t, report, "client_config_ready", StatusPass)
	requireNotChecked(t, report, "nuget_config_spelling", "On Linux it ignores the file")
}

func TestRepositoriesWithoutAFeedKeepTheirNuGetChoices(t *testing.T) {
	report := offlineNuGetReport(t, map[string]string{
		"nuget.config": nugetConfigFile(`<config><add key="signatureValidationMode" value="require" /></config><packageSources>` + nugetOrgSource + `<add key="lab" value="http://lab.example/v3/index.json" allowInsecureConnections="true" /></packageSources>`),
		"app.csproj":   `<Project><PropertyGroup><RestoreSources>https://api.nuget.org/v3/index.json</RestoreSources></PropertyGroup></Project>`,
	})
	if report.Status != StatusNotSetUp || len(problemCodes(report)) != 0 {
		t.Fatalf("status = %s, problems = %v", report.Status, problemCodes(report))
	}
}

func TestMSBuildFilesThatChangePackageSources(t *testing.T) {
	project := func(property string, value string) string {
		return `<Project xmlns="http://schemas.microsoft.com/developer/msbuild/2003"><PropertyGroup><` + property + `>` + value + `</` + property + `></PropertyGroup></Project>`
	}
	extra := project("RestoreAdditionalProjectSources", "$(RestoreAdditionalProjectSources);https://user:hunter2@lab.example/v3/index.json;../packages")
	solution := "Microsoft Visual Studio Solution File, Format Version 12.00\r\nProject(\"{FAE04EC0-301F-11D3-BF4B-00C04F79EFBC}\") = \"App\", \"src\\App\\App.csproj\", \"{1}\"\r\nEndProject\r\nProject(\"{2150E333}\") = \"docs\", \"docs\", \"{2}\"\r\nEndProject\r\n"
	for name, files := range map[string]map[string]string{
		"in the directory":        {"App.csproj": extra},
		"shared properties":       {"Directory.Build.props": extra},
		"listed in a .sln":        {"All.sln": solution, "src/App/App.csproj": extra},
		"listed in a .slnx":       {"All.slnx": `<Solution><Folder Name="/src/"><Project Path="src/App/App.fsproj" /></Folder></Solution>`, "src/App/App.fsproj": extra},
		"solution outside itself": {"All.slnx": `<Solution><Project Path="../../outside/App.csproj" /><Project Path="App.csproj" /></Solution>`, "App.csproj": extra},
	} {
		files["NuGet.Config"] = nugetConfigFile(clearedFeed)
		report := offlineNuGetReport(t, files)
		found := requireCode(t, report, "registry_route_bypasses_packagemaze", StatusWarning)
		if !strings.Contains(found.Summary, "sets RestoreAdditionalProjectSources to lab.example, outside Feed acme/dotnet") {
			t.Fatalf("%s: summary = %q", name, found.Summary)
		}
		var rendered bytes.Buffer
		if err := Write(report, FormatJSON, &rendered); err != nil || strings.Contains(rendered.String(), "hunter2") {
			t.Fatalf("%s: err = %v, report = %s", name, err, rendered.String())
		}
	}

	mapped := offlineNuGetReport(t, map[string]string{"NuGet.Config": nugetConfigFile(clearedFeed + nugetFeedMapping), "App.csproj": extra})
	forbidCode(t, mapped, "registry_route_bypasses_packagemaze")

	computed := offlineNuGetReport(t, map[string]string{"NuGet.Config": nugetConfigFile(clearedFeed), "App.csproj": project("RestoreSources", "$(MyFeed)"), "Directory.Build.props": project("RestoreConfigFile", "ci.config")})
	if got := problemCodes(computed); len(got) != 0 {
		t.Fatalf("problems = %v", got)
	}
	requireNotChecked(t, computed, "nuget_dynamic_config", "computes part of RestoreSources")
	requireNotChecked(t, computed, "nuget_dynamic_config", "sets RestoreConfigFile")

	only := offlineNuGetReport(t, map[string]string{"App.csproj": project("RestoreSources", "https://pkg.packagemaze.com/acme/dotnet/v3/index.json")})
	requireCode(t, only, "client_config_ready", StatusPass)
}

func TestUnreadableNuGetFilesAreReportedAsNotChecked(t *testing.T) {
	report := offlineNuGetReport(t, map[string]string{"nuget.config": "<configuration>", "App.csproj": "nothing"})
	requireNotChecked(t, report, "nuget_dynamic_config", "nuget.config is not valid XML")
	requireNotChecked(t, report, "nuget_dynamic_config", "App.csproj is not valid XML")

	report = offlineNuGetReport(t, map[string]string{"nuget.config": nugetConfigFile(`<packageSources><add key="feed" value="%FEED_URL%" /></packageSources>`)})
	requireNotChecked(t, report, "nuget_dynamic_config", "source feed from an environment variable")
}

func TestHTTPProberReadsANuGetServiceIndex(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet || request.URL.Path != "/acme/dotnet/v3/index.json" {
			t.Errorf("request = %s %s", request.Method, request.URL)
		}
		if request.Header.Get("Authorization") != "Basic "+base64.StdEncoding.EncodeToString([]byte("__token__:pm_good")) {
			writer.Header().Set("WWW-Authenticate", `Basic realm="PackageMaze"`)
			writer.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = writer.Write([]byte(`{"version":"3.0.0","resources":[]}`))
	}))
	defer server.Close()
	domain, err := newPackageClientDomain(server.URL, true)
	if err != nil {
		t.Fatal(err)
	}
	prober := NewHTTPProber(server.Client(), true)
	for token, want := range map[string]ProbeOutcome{"pm_good": ProbeAccepted, "pm_bad": ProbeTokenRejected} {
		result := prober.Probe(context.Background(), ProbeRequest{Feed: domain.feed("acme", "dotnet"), Protocol: ProtocolNuGet, Token: token})
		if result.Outcome != want {
			t.Fatalf("%s: result = %#v", token, result)
		}
	}
}

func TestExplicitFeedAsksOnlyTheRequestsItNeeds(t *testing.T) {
	missing := ProbeResult{Outcome: ProbeFeedNotFound, StatusCode: 404}
	refused := ProbeResult{Outcome: ProbeTokenRejected, StatusCode: 401}
	for _, test := range []struct {
		name    string
		results map[ArtifactProtocol]ProbeResult
		asked   []ArtifactProtocol
		code    string
		status  Status
	}{
		{"good Token on a NuGet Feed", map[ArtifactProtocol]ProbeResult{ProtocolNpm: missing, ProtocolPyPI: missing, ProtocolHex: missing}, []ArtifactProtocol{ProtocolNpm, ProtocolPyPI, ProtocolNuGet}, "read_token_ready", StatusPass},
		{"good Token on an npm Feed", nil, []ArtifactProtocol{ProtocolNpm}, "read_token_ready", StatusPass},
		{"good Token on a PyPI Feed", map[ArtifactProtocol]ProbeResult{ProtocolNpm: missing}, []ArtifactProtocol{ProtocolNpm, ProtocolPyPI}, "read_token_ready", StatusPass},
		{"good Token on a Hex Feed", map[ArtifactProtocol]ProbeResult{ProtocolNpm: missing, ProtocolPyPI: refused}, []ArtifactProtocol{ProtocolNpm, ProtocolPyPI, ProtocolHex}, "read_token_ready", StatusPass},
		{"good Token on a Maven Feed", map[ArtifactProtocol]ProbeResult{ProtocolNpm: missing, ProtocolPyPI: missing, ProtocolNuGet: missing}, []ArtifactProtocol{ProtocolNpm, ProtocolPyPI, ProtocolNuGet, ProtocolMaven}, "read_token_ready", StatusPass},
		{"Token that can only publish to a Maven Feed", map[ArtifactProtocol]ProbeResult{ProtocolNpm: missing, ProtocolPyPI: missing, ProtocolNuGet: missing, ProtocolMaven: {Outcome: ProbeTokenRejected, StatusCode: 403}, ProtocolHex: refused}, []ArtifactProtocol{ProtocolNpm, ProtocolPyPI, ProtocolNuGet, ProtocolMaven}, "read_token_rejected", StatusFail},
		{"Token a Hex Feed refuses", map[ArtifactProtocol]ProbeResult{ProtocolNpm: missing, ProtocolPyPI: refused, ProtocolHex: refused}, []ArtifactProtocol{ProtocolNpm, ProtocolPyPI, ProtocolHex}, "read_token_rejected", StatusFail},
		{"refused Token", map[ArtifactProtocol]ProbeResult{ProtocolNpm: refused}, []ArtifactProtocol{ProtocolNpm}, "read_token_rejected", StatusFail},
		{"no such protocol", map[ArtifactProtocol]ProbeResult{ProtocolNpm: missing, ProtocolPyPI: missing, ProtocolNuGet: missing, ProtocolMaven: missing, ProtocolHex: refused}, []ArtifactProtocol{ProtocolNpm, ProtocolPyPI, ProtocolNuGet, ProtocolMaven, ProtocolHex}, "feed_not_found", StatusFail},
	} {
		t.Run(test.name, func(t *testing.T) {
			prober := &fakeProber{results: test.results}
			report := runDoctor(t, Config{Dir: writeFixture(t, nil), Feed: "acme/dotnet"}, map[string]string{"MAZE_TOKEN": "pm_live_secret"}, prober)
			requireCode(t, report, test.code, test.status)
			var asked []ArtifactProtocol
			for _, request := range prober.requests {
				asked = append(asked, request.Protocol)
			}
			if !slices.Equal(asked, test.asked) {
				t.Fatalf("asked = %v, want %v", asked, test.asked)
			}
		})
	}
}

func TestNuGetCredentialVariableStandsInForAToken(t *testing.T) {
	dir := writeFixture(t, map[string]string{"NuGet.Config": nugetConfigFile(clearedFeed)})
	report := runDoctor(t, Config{Dir: dir}, map[string]string{"NuGetPackageSourceCredentials_packagemaze": "Username=__token__;Password=pm_live_secret"}, &fakeProber{})
	found := requireCode(t, report, "client_credential_present", StatusPass)
	if !strings.Contains(found.Summary, "NuGetPackageSourceCredentials_packagemaze") || strings.Contains(found.Summary, "pm_live") {
		t.Fatalf("summary = %q", found.Summary)
	}
	missing := requireCode(t, runDoctor(t, Config{Dir: dir}, map[string]string{"NPM_TOKEN": "x"}, &fakeProber{}), "token_env_missing", StatusFail)
	if !strings.Contains(missing.Remediation, "NuGetPackageSourceCredentials_<source name>") {
		t.Fatalf("remediation = %q", missing.Remediation)
	}
}

func TestFeedSharedByNuGetAndAnotherProtocolIsOneConflict(t *testing.T) {
	report := offlineNuGetReport(t, map[string]string{
		"NuGet.Config": nugetConfigFile(clearedFeed),
		".npmrc":       "registry=https://pkg.packagemaze.com/acme/dotnet/\n",
	})
	conflict := requireCode(t, report, "feed_protocol_conflict", StatusWarning)
	if !strings.Contains(conflict.Summary, "NuGet clients (NuGet.Config)") || !strings.Contains(conflict.Summary, "(.npmrc)") {
		t.Fatalf("summary = %q", conflict.Summary)
	}
	if count := strings.Count(strings.Join(codes(report), " "), "feed_protocol_conflict"); count != 1 {
		t.Fatalf("conflicts = %d", count)
	}
}

func TestSetupMazeStepInADotnetJobIsANuGetFeed(t *testing.T) {
	workflow := strings.NewReplacer("acme/npm", "acme/dotnet", "actions/setup-node@v6", "actions/setup-dotnet@v5", "npm ci", "dotnet restore").Replace(healthyWorkflow)
	report := offlineNuGetReport(t, map[string]string{".github/workflows/ci.yml": workflow})
	if len(report.Feeds) != 1 || report.Feeds[0].Protocol != ProtocolNuGet {
		t.Fatalf("Feeds = %#v", report.Feeds)
	}
}
