package mavenrepo

import (
	"encoding/xml"
	"net/url"
	"strings"
	"testing"
)

func parse(t *testing.T, value string) *url.URL {
	t.Helper()
	parsed, err := url.Parse(value)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

func TestRepositoryURLTakesOnlyAFeedURL(t *testing.T) {
	if got, err := RepositoryURL(parse(t, "https://pkg.packagemaze.com/acme/jvm/")); err != nil || got != "https://pkg.packagemaze.com/acme/jvm" {
		t.Errorf("repository = %q, err = %v", got, err)
	}
	for _, value := range []string{"https://pkg.packagemaze.com", "https://pkg.packagemaze.com/acme", "https://pkg.packagemaze.com/acme/jvm/maven2", "https://pkg.packagemaze.com/acme/$%7Benv.HOME%7D"} {
		if got, err := RepositoryURL(parse(t, value)); err == nil {
			t.Errorf("%s was accepted as %s", value, got)
		}
	}
}

func TestSettingsMirrorEveryRepositoryAndReferToTheToken(t *testing.T) {
	var parsed struct {
		Mirrors []struct {
			ID       string `xml:"id"`
			MirrorOf string `xml:"mirrorOf"`
			URL      string `xml:"url"`
		} `xml:"mirrors>mirror"`
		Servers []struct {
			ID       string `xml:"id"`
			Username string `xml:"username"`
			Password string `xml:"password"`
		} `xml:"servers>server"`
	}
	if err := xml.Unmarshal([]byte(Settings("https://pkg.packagemaze.com/acme/jvm")), &parsed); err != nil {
		t.Fatal(err)
	}
	if len(parsed.Mirrors) != 1 || len(parsed.Servers) != 2 {
		t.Fatalf("settings = %+v", parsed)
	}
	mirror, server := parsed.Mirrors[0], parsed.Servers[0]
	if mirror.MirrorOf != "*" || mirror.URL != "https://pkg.packagemaze.com/acme/jvm" || mirror.ID != "packagemaze" ||
		server.ID != mirror.ID || server.Username != "__token__" || server.Password != "${env.MAZE_TOKEN}" {
		t.Errorf("settings = %+v", parsed)
	}
	if publish := parsed.Servers[1]; publish.ID != "packagemaze-publish" || publish.Username != "__token__" || publish.Password != "${env.MAZE_PUBLISH_TOKEN}" {
		t.Errorf("publish server = %+v", publish)
	}
}

func TestMavenArgsNameTheSettingsFirstAndPinTheCertificateCheck(t *testing.T) {
	got := MavenArgs("/private/settings.xml")
	if !strings.HasPrefix(got, "-s /private/settings.xml ") {
		t.Errorf("args = %s", got)
	}
	for _, pin := range []string{
		"-Daether.connector.https.securityMode=default",
		"-Daether.connector.https.securityMode.packagemaze=default",
		"-Daether.transport.https.securityMode=default",
		"-Daether.transport.https.securityMode.packagemaze=default",
		"-Dmaven.wagon.http.ssl.insecure=false",
		"-Dmaven.resolver.transport=auto",
	} {
		if !strings.Contains(got+" ", " "+pin+" ") {
			t.Errorf("%s is missing from %s", pin, got)
		}
	}
	if err := RefuseInsecure("MAVEN_ARGS", got); err != nil {
		t.Errorf("the pins themselves are refused: %v", err)
	}
}

func TestRefuseInsecure(t *testing.T) {
	for _, arguments := range [][]string{
		{"mvn", "-Daether.connector.https.securityMode=insecure", "verify"},
		{"mvn", "-Daether.transport.https.securityMode=insecure"},
		{"mvn", "-Daether.connector.https.securityMode.packagemaze=insecure"},
		{"mvn", "-D", "aether.transport.https.securityMode=insecure"},
		{"mvn", "--define", "maven.wagon.http.ssl.insecure=true"},
		{"mvn", "--define=maven.wagon.http.ssl.insecure=true"},
		{"mvn", "-Dmaven.wagon.http.ssl.insecure"},
		{"mvn", "-Dmaven.wagon.http.ssl.allowall=true"},
		{"mvn", "-Dmaven.wagon.http.ssl.ignore.validity.dates=true"},
		{"sh", "-c", `cd app && mvn "-Dmaven.wagon.http.ssl.insecure=true" verify`},
	} {
		if err := RefuseInsecure("the command", arguments...); err == nil || !strings.Contains(err.Error(), "certificate") {
			t.Errorf("%q: err = %v", arguments, err)
		}
	}
	for _, arguments := range [][]string{
		nil,
		{"mvn", "verify", "-DskipTests"},
		{"mvn", "-Daether.connector.https.securityMode=default"},
		{"mvn", "-Dmaven.wagon.http.ssl.insecure=false"},
		{"grep", "-r", "maven.wagon.http.ssl.insecure=true", "."},
	} {
		if err := RefuseInsecure("the command", arguments...); err != nil {
			t.Errorf("%q: err = %v", arguments, err)
		}
	}
}

func TestCheckMavenVersion(t *testing.T) {
	for version, accepted := range map[string]bool{
		"": true, "unknown": true, "3.9.0": true, "3.9.16": true, "3.10.0": true, "4.0.0-rc-7": true,
		"3.8.7": false, "3.6.3": false, "2.2.1": false,
	} {
		if err := CheckMavenVersion(version); (err == nil) != accepted {
			t.Errorf("%q: err = %v", version, err)
		}
	}
}

func TestCoursierFiles(t *testing.T) {
	got := CoursierCredentials(parse(t, "https://pkg.packagemaze.com:8443/acme/jvm"), "a\\b\nc é")
	want := "packagemaze.host=pkg.packagemaze.com\n" +
		"packagemaze.username=__token__\n" +
		`packagemaze.password=a\\b\u000ac \u00e9` + "\n" +
		"packagemaze.https-only=true\n"
	if got != want {
		t.Errorf("credentials = %q", got)
	}
	if local := CoursierCredentials(parse(t, "http://127.0.0.1:8787/acme/jvm"), "t"); !strings.Contains(local, "https-only=false") {
		t.Errorf("local credentials = %q", local)
	}
	if mirrors := CoursierMirrors("https://pkg.packagemaze.com/acme/jvm"); mirrors != "packagemaze.from=https://repo1.maven.org/maven2;https://repo.maven.apache.org/maven2\npackagemaze.to=https://pkg.packagemaze.com/acme/jvm\n" {
		t.Errorf("mirrors = %q", mirrors)
	}
}
