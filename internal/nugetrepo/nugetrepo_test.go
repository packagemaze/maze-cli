package nugetrepo

import (
	"encoding/xml"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

const token = "maze_ci_nuget_secret"

func parse(t *testing.T, value string) *url.URL {
	t.Helper()
	parsed, err := url.Parse(value)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

type entry struct {
	Key             string `xml:"key,attr"`
	Value           string `xml:"value,attr"`
	ProtocolVersion string `xml:"protocolVersion,attr"`
	Pattern         string `xml:"pattern,attr"`
}

func TestSourcesNamesEachFeedsServiceIndex(t *testing.T) {
	sources, err := Sources(parse(t, "https://pkg.packagemaze.com/acme/nuget/"), parse(t, "https://pkg.packagemaze.com/acme/my.other-feed"))
	if err != nil {
		t.Fatal(err)
	}
	want := []Source{
		{Name: "packagemaze", URL: "https://pkg.packagemaze.com/acme/nuget/v3/index.json"},
		{Name: "packagemaze_2", URL: "https://pkg.packagemaze.com/acme/my.other-feed/v3/index.json"},
	}
	if len(sources) != 2 || sources[0] != want[0] || sources[1] != want[1] {
		t.Fatalf("sources = %v", sources)
	}
	for _, v := range Variables(sources, token) {
		if !regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`).MatchString(v.Name) {
			t.Errorf("a POSIX shell cannot export %q", v.Name)
		}
	}
}

func TestSourcesRefusesAnyOtherFeedURL(t *testing.T) {
	for _, value := range []string{
		"https://pkg.packagemaze.com",
		"https://pkg.packagemaze.com/nuget",
		"https://pkg.packagemaze.com/acme/nuget/v3/index.json",
		"https://pkg.packagemaze.com/acme/%25MAZE_TOKEN%25",
	} {
		if sources, err := Sources(parse(t, value)); err == nil || !strings.Contains(err.Error(), "not a NuGet Feed URL") {
			t.Errorf("%s: sources = %v, err = %v", value, sources, err)
		}
	}
}

func TestConfigHasOnlyTheFeedsAndRefersToTheToken(t *testing.T) {
	sources, err := Sources(parse(t, "https://pkg.packagemaze.com/acme/nuget"), parse(t, "https://pkg.packagemaze.com/acme/other"))
	if err != nil {
		t.Fatal(err)
	}
	config := Config(sources)
	var parsed struct {
		Sources struct {
			Clear *struct{} `xml:"clear"`
			Add   []entry   `xml:"add"`
		} `xml:"packageSources"`
		Credentials struct {
			Clear  *struct{} `xml:"clear"`
			First  []entry   `xml:"packagemaze>add"`
			Second []entry   `xml:"packagemaze_2>add"`
		} `xml:"packageSourceCredentials"`
		Mapping struct {
			Clear   *struct{} `xml:"clear"`
			Sources []struct {
				Key      string  `xml:"key,attr"`
				Packages []entry `xml:"package"`
			} `xml:"packageSource"`
		} `xml:"packageSourceMapping"`
	}
	if err := xml.Unmarshal([]byte(config), &parsed); err != nil {
		t.Fatalf("%v\n%s", err, config)
	}
	if parsed.Sources.Clear == nil || parsed.Mapping.Clear == nil || len(parsed.Sources.Add) != 2 || len(parsed.Mapping.Sources) != 2 {
		t.Fatalf("config = %s", config)
	}
	if parsed.Credentials.Clear != nil {
		t.Error("NuGet rejects a file with <clear /> in packageSourceCredentials")
	}
	for index, source := range sources {
		added, mapped := parsed.Sources.Add[index], parsed.Mapping.Sources[index]
		if added.Key != source.Name || added.Value != source.URL || added.ProtocolVersion != "3" {
			t.Errorf("source %d = %+v", index, added)
		}
		if mapped.Key != source.Name || len(mapped.Packages) != 1 || mapped.Packages[0].Pattern != "*" {
			t.Errorf("mapping %d = %+v", index, mapped)
		}
	}
	for _, credentials := range [][]entry{parsed.Credentials.First, parsed.Credentials.Second} {
		got := map[string]string{}
		for _, item := range credentials {
			got[item.Key] = item.Value
		}
		if len(got) != 3 || got["Username"] != "__token__" || got["ClearTextPassword"] != "%MAZE_TOKEN%" || got["ValidAuthenticationTypes"] != "basic" {
			t.Errorf("credentials = %v", got)
		}
	}
	for _, weakening := range []string{"allowInsecureConnections", "disableTLSCertificateValidation"} {
		if strings.Contains(config, weakening) {
			t.Errorf("config sets %s", weakening)
		}
	}
}

func TestVariablesCarryTheTokenForEachSource(t *testing.T) {
	got := map[string]string{}
	for _, v := range Variables([]Source{{Name: "packagemaze"}, {Name: "packagemaze_2"}}, token) {
		got[v.Name] = v.Value
	}
	credential := "Username=__token__;Password=" + token + ";ValidAuthenticationTypes=Basic"
	if len(got) != 3 || got["NUGET_API_KEY"] != token ||
		got["NuGetPackageSourceCredentials_packagemaze"] != credential ||
		got["NuGetPackageSourceCredentials_packagemaze_2"] != credential {
		t.Errorf("variables = %v", got)
	}
}
