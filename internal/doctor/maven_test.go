package doctor

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

const (
	mavenFeedURL    = "https://pkg.packagemaze.com/acme/jars/"
	bypassWarning   = "registry_route_bypasses_packagemaze:warning"
	insecureWarning = "insecure_connection_allowed:warning"
	insecureFailure = "insecure_connection_allowed:fail"
	wrongURL        = "client_config_wrong_registry:fail"
	literalToken    = "client_config_contains_literal_token:fail"
	credential      = "client_config_contains_credentials:warning"
)

func mavenRepositoryXML(item string, id string, url string) string {
	return "<" + item + "><id>" + id + "</id><url>" + url + "</url></" + item + ">"
}

func pomWith(content string) string {
	return `<?xml version="1.0"?><project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion>` + content + `</project>`
}

func settingsWith(content string) string {
	return `<settings xmlns="http://maven.apache.org/SETTINGS/1.2.0">` + content + `</settings>`
}

func feedMirror(mirrorOf string) string {
	return `<mirrors><mirror><id>packagemaze</id><mirrorOf>` + mirrorOf + `</mirrorOf><url>` + mavenFeedURL + `</url></mirror></mirrors>`
}

func offlineReport(t *testing.T, files map[string]string, env map[string]string) Report {
	t.Helper()
	variables := map[string]string{"MAZE_TOKEN": "pm_live_secret"}
	for name, value := range env {
		variables[name] = value
	}
	return runDoctor(t, Config{Dir: writeFixture(t, files), Offline: true}, variables, &fakeProber{})
}

type jvmFinding struct {
	name    string
	files   map[string]string
	env     map[string]string
	want    []string
	summary string
}

func runJVMFindings(t *testing.T, tests []jvmFinding) {
	t.Helper()
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			report := offlineReport(t, test.files, test.env)
			got := problemCodes(report)
			slices.Sort(got)
			slices.Sort(test.want)
			if !slices.Equal(got, test.want) {
				t.Fatalf("problems = %v, want %v\n%#v", got, test.want, report.Checks)
			}
			if test.summary != "" && !slices.ContainsFunc(report.Checks, func(item Check) bool { return strings.Contains(item.Summary, test.summary) }) {
				t.Fatalf("no summary contains %q: %#v", test.summary, report.Checks)
			}
			if len(report.Feeds) != 1 || report.Feeds[0].Slug() != "acme/jars" || report.Feeds[0].Protocol != ProtocolMaven {
				t.Fatalf("Feeds = %#v", report.Feeds)
			}
			var rendered bytes.Buffer
			if err := Write(report, FormatMarkdown, &rendered); err != nil || strings.Contains(rendered.String(), "pm_abc") || strings.Contains(rendered.String(), "hunter2") {
				t.Fatalf("err = %v, report = %s", err, rendered.String())
			}
		})
	}
}

func TestMavenFindings(t *testing.T) {
	asCentral := "<repositories>" + mavenRepositoryXML("repository", "central", mavenFeedURL) + "</repositories>"
	pluginsAsCentral := "<pluginRepositories>" + mavenRepositoryXML("pluginRepository", "central", mavenFeedURL) + "</pluginRepositories>"
	complete := pomWith(asCentral + pluginsAsCentral)
	runJVMFindings(t, []jvmFinding{
		{"Feed in place of Central", map[string]string{"pom.xml": complete}, nil, nil, "pom.xml points Maven at Feed acme/jars."},
		{"without the last slash", map[string]string{"pom.xml": strings.ReplaceAll(complete, "/jars/", "/jars")}, nil, nil, ""},
		{"mirror of everything", map[string]string{"pom.xml": pomWith("<repositories>" + mavenRepositoryXML("repository", "other", "https://repo.example/maven") + "</repositories>"), ".mvn/settings.xml": settingsWith(feedMirror("*"))}, nil, nil, ".mvn/settings.xml points Maven"},
		{"Feed next to Central", map[string]string{"pom.xml": pomWith("<repositories>" + mavenRepositoryXML("repository", "feed", mavenFeedURL) + "</repositories>")}, nil, []string{bypassWarning}, "Maven still takes packages and plugins from Maven Central when the Feed does not serve them"},
		{"plugins from Central", map[string]string{"pom.xml": pomWith(asCentral)}, nil, []string{bypassWarning}, "Maven still takes plugins from Maven Central"},
		{"another repository", map[string]string{"pom.xml": pomWith("<repositories>" + mavenRepositoryXML("repository", "central", mavenFeedURL) + mavenRepositoryXML("repository", "spring", "https://repo.spring.io/release") + "</repositories>" + pluginsAsCentral)}, nil, []string{bypassWarning}, "pom.xml takes repositories.spring from repo.spring.io, outside Feed acme/jars."},
		{"repository of a profile", map[string]string{"pom.xml": pomWith(asCentral + pluginsAsCentral + "<profiles><profile><repositories>" + mavenRepositoryXML("repository", "extra", "https://repo.example/m2") + "</repositories></profile></profiles>")}, nil, []string{bypassWarning}, "repositories.extra from repo.example"},
		{"repository of a module", map[string]string{"pom.xml": pomWith(asCentral + pluginsAsCentral + "<modules><module>lib</module><module>../outside</module></modules>"), "lib/pom.xml": pomWith("<modules><module>deep</module></modules>"), "lib/deep/pom.xml": pomWith("<repositories>" + mavenRepositoryXML("repository", "extra", "https://repo.example/m2") + "</repositories>")}, nil, []string{bypassWarning}, "lib/deep/pom.xml takes repositories.extra"},
		{"mirror with an exception", map[string]string{"pom.xml": pomWith("<repositories>" + mavenRepositoryXML("repository", "spring", "https://repo.spring.io/release") + "</repositories>"), "settings.xml": settingsWith(feedMirror("*,!spring"))}, nil, []string{bypassWarning}, "repositories.spring from repo.spring.io"},
		{"mirror of Central only", map[string]string{"pom.xml": pomWith(""), "settings.xml": settingsWith(feedMirror("central"))}, nil, nil, ""},
		{"settings named in maven.config", map[string]string{"pom.xml": pomWith(""), ".mvn/maven.config": "--settings\nci/maven.xml\n-B", "ci/maven.xml": settingsWith(feedMirror("*"))}, nil, nil, "ci/maven.xml points Maven"},
		{"publish target only", map[string]string{"pom.xml": pomWith(asCentral + pluginsAsCentral + "<distributionManagement><repository><id>feed</id><url>" + mavenFeedURL + "</url></repository><snapshotRepository><id>s</id><url>https://repo.example/snapshots</url></snapshotRepository></distributionManagement>")}, nil, nil, ""},
		{"address from a property", map[string]string{"pom.xml": pomWith("<properties><feed>acme/jars</feed></properties>" + strings.ReplaceAll(asCentral+pluginsAsCentral, "acme/jars", "${feed}"))}, nil, nil, "points Maven at Feed acme/jars"},
		{"path under the Feed", map[string]string{"pom.xml": strings.ReplaceAll(complete, "/jars/", "/jars/maven2/")}, nil, []string{wrongURL, wrongURL}, "a Maven repository is the Feed Base URL itself"},
		{"plain http", map[string]string{"pom.xml": strings.ReplaceAll(complete, "https:", "http:")}, nil, []string{wrongURL, wrongURL}, "over https only"},
		{"Token in settings", map[string]string{"settings.xml": settingsWith(feedMirror("*") + "<servers><server><id>packagemaze</id><username>__token__</username><password>pm_abc123</password></server></servers>")}, nil, []string{literalToken}, "servers.packagemaze.password"},
		{"password in settings", map[string]string{"settings.xml": settingsWith(feedMirror("*") + "<servers><server><id>nexus</id><password>hunter2</password></server></servers>")}, nil, []string{credential}, "servers.nexus.password"},
		{"encrypted password in settings", map[string]string{"settings.xml": settingsWith(feedMirror("*") + "<servers><server><id>nexus</id><password>{COQLCE6DU6GtcS5P=}</password></server></servers>")}, nil, []string{credential}, ""},
		{"password from the environment", map[string]string{"settings.xml": settingsWith(feedMirror("*") + "<servers><server><id>packagemaze</id><password>${env.MAZE_TOKEN}</password></server></servers>")}, nil, nil, ""},
		{"certificate check off", map[string]string{"pom.xml": complete, ".mvn/maven.config": "-Daether.connector.https.securityMode=insecure"}, nil, []string{insecureFailure}, ".mvn/maven.config sets aether.connector.https.securityMode to insecure"},
		{"certificate check off in older Maven", map[string]string{"pom.xml": complete, ".mvn/jvm.config": "-Xmx1g -Dmaven.wagon.http.ssl.insecure=true"}, nil, []string{insecureWarning}, ".mvn/jvm.config sets maven.wagon.http.ssl.insecure, so Maven before 3.9"},
		{"certificate check off in the environment", map[string]string{"pom.xml": complete}, map[string]string{"MAVEN_OPTS": "-Dmaven.wagon.http.ssl.insecure=false -Dmaven.wagon.http.ssl.allowall"}, []string{insecureWarning}, "env:MAVEN_OPTS sets maven.wagon.http.ssl.allowall"},
	})
}

func TestEveryMavenSwitchThatWeakensTheCertificateCheckIsReported(t *testing.T) {
	pom := pomWith("")
	for _, test := range []struct {
		arguments string
		want      []string
		summary   string
	}{
		{"-Daether.connector.https.securityMode=insecure", []string{insecureFailure}, "so Maven does not check any server's certificate"},
		{"-Daether.transport.https.securityMode=insecure", []string{insecureFailure}, "so Maven 4 does not check any server's certificate"},
		{"-Daether.connector.https.securityMode.packagemaze=insecure", []string{insecureFailure}, "sets aether.connector.https.securityMode.packagemaze to insecure, so Maven does not check the certificate of repository packagemaze"},
		{"-Daether.transport.https.securityMode.packagemaze=insecure", []string{insecureFailure}, "so Maven 4 does not check the certificate of repository packagemaze"},
		{"-Dmaven.wagon.http.ssl.insecure=true", []string{insecureWarning}, "sets maven.wagon.http.ssl.insecure"},
		{"-Dmaven.wagon.http.ssl.allowall=true", []string{insecureWarning}, "sets maven.wagon.http.ssl.allowall"},
		{"-Dmaven.wagon.http.ssl.ignore.validity.dates=true", []string{insecureWarning}, "sets maven.wagon.http.ssl.ignore.validity.dates"},
		{"-D aether.transport.https.securityMode=insecure", []string{insecureFailure}, ""},
		{"--define maven.wagon.http.ssl.insecure", []string{insecureWarning}, ""},
		{"--define=maven.wagon.http.ssl.insecure=true", []string{insecureWarning}, ""},
		{"-Daether.connector.https.securityMode=\"insecure\"", []string{insecureFailure}, ""},
		{"-Daether.connector.https.securityMode=default -Daether.transport.https.securityMode.packagemaze=default -Dmaven.wagon.http.ssl.insecure=false", nil, ""},
		{"-X --define", nil, ""},
	} {
		inFile := map[string]string{"pom.xml": pom, "settings.xml": settingsWith(feedMirror("*")), ".mvn/maven.config": test.arguments}
		inEnvironment := map[string]string{"pom.xml": pom, "settings.xml": settingsWith(feedMirror("*"))}
		for name, report := range map[string]Report{
			".mvn/maven.config": offlineReport(t, inFile, nil),
			"env:MAVEN_ARGS":    offlineReport(t, inEnvironment, map[string]string{"MAVEN_ARGS": test.arguments}),
		} {
			if got := problemCodes(report); !slices.Equal(got, test.want) {
				t.Errorf("%s in %s: problems = %v, want %v", test.arguments, name, got, test.want)
			}
			if test.want != nil && !strings.HasPrefix(report.Checks[0].Summary, name+" sets ") || !strings.Contains(report.Checks[0].Summary, test.summary) {
				t.Errorf("%s in %s: summary = %q", test.arguments, name, report.Checks[0].Summary)
			}
		}
	}
}

func TestSecretsInCommittedMavenFiles(t *testing.T) {
	const reference = "Bearer ${env.MAZE_TOKEN}"
	header := func(name string, value string) string {
		return settingsWith(feedMirror("*") + "<servers><server><id>packagemaze</id><configuration><httpHeaders><property><name>" + name + "</name><value>" + value + "</value></property></httpHeaders></configuration></server></servers>")
	}
	wagon := settingsWith(feedMirror("*") + "<servers><server><id>nexus</id><configuration><httpConfiguration><all><headers><property><name>Authorization</name><value>Bearer hunter2</value></property></headers></all></httpConfiguration></configuration></server></servers>")
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("__token__:pm_abc123"))
	good := header("Authorization", reference)
	const inHeader = "settings.xml commits a literal PackageMaze Token Secret in servers.packagemaze.httpHeaders.Authorization."
	runJVMFindings(t, []jvmFinding{
		{"header from the environment", map[string]string{"settings.xml": good}, nil, nil, ""},
		{"whole header from the environment", map[string]string{"settings.xml": header("Authorization", "${env.AUTHORIZATION}")}, nil, nil, ""},
		{"another header", map[string]string{"settings.xml": header("X-Team", "build")}, nil, nil, ""},
		{"Token in the header", map[string]string{"settings.xml": header("Authorization", "Bearer pm_abc123")}, nil, []string{literalToken}, inHeader},
		{"Token in .mvn/settings.xml", map[string]string{".mvn/settings.xml": header("Authorization", "Bearer pm_abc123")}, nil, []string{literalToken}, ".mvn/" + inHeader},
		{"Token in a Basic header", map[string]string{"settings.xml": header("Authorization", basic)}, nil, []string{literalToken}, inHeader},
		{"Token in another header", map[string]string{"settings.xml": header("X-Token", "pm_abc123")}, nil, []string{literalToken}, "in value."},
		{"another secret in the header", map[string]string{"settings.xml": header("authorization", "Bearer hunter2")}, nil, []string{credential}, "settings.xml commits a credential in servers.packagemaze.httpHeaders.Authorization."},
		{"secret beside a reference", map[string]string{"settings.xml": header("Authorization", "Bearer hunter2${env.SUFFIX}")}, nil, []string{credential}, ""},
		{"header of the older transport", map[string]string{"settings.xml": wagon}, nil, []string{credential}, "servers.nexus.httpHeaders.Authorization"},
		{"Token in a settings comment", map[string]string{"settings.xml": good + "<!-- Bearer pm_abc123 -->"}, nil, []string{literalToken}, "settings.xml commits a literal PackageMaze Token Secret in the file."},
		{"Token in a POM property", map[string]string{"settings.xml": good, "pom.xml": pomWith("<properties><feed.token>pm_abc123</feed.token></properties>")}, nil, []string{literalToken}, "pom.xml commits a literal PackageMaze Token Secret in feed.token."},
		{"Token in a module's POM", map[string]string{"settings.xml": good, "pom.xml": pomWith("<modules><module>lib</module></modules>"), "lib/pom.xml": pomWith("<properties><t>pm_abc123</t></properties>")}, nil, []string{literalToken}, "lib/pom.xml commits"},
		{"Token in a POM that is not valid XML", map[string]string{"settings.xml": good, "pom.xml": "<project><t>pm_abc123</t>"}, nil, []string{literalToken}, "pom.xml commits"},
		{"Token in maven.config", map[string]string{"settings.xml": good, ".mvn/maven.config": "-Dtoken=pm_abc123"}, nil, []string{literalToken}, ".mvn/maven.config commits a literal PackageMaze Token Secret in the file."},
		{"Token in jvm.config", map[string]string{"settings.xml": good, ".mvn/jvm.config": "-Dtoken=pm_abc123"}, nil, []string{literalToken}, ".mvn/jvm.config commits"},
		{"Token in the environment's arguments", map[string]string{"settings.xml": good}, map[string]string{"MAVEN_ARGS": "-Dtoken=pm_abc123"}, nil, ""},
	})
}

func TestTokenInACommittedMavenFileIsReportedWithoutAFeed(t *testing.T) {
	report := offlineReport(t, map[string]string{"pom.xml": pomWith("<properties><t>pm_abc123</t></properties>")}, nil)
	requireCode(t, report, "client_config_contains_literal_token", StatusFail)
	if report.Status != StatusFail {
		t.Fatalf("status = %s", report.Status)
	}
}

func TestGradleFindings(t *testing.T) {
	kotlin := func(repositories string) string {
		return "dependencyResolutionManagement {\n    repositories {\n" + repositories + "\n    }\n}\n"
	}
	feed := "maven { url = uri(\"" + mavenFeedURL + "\") }"
	runJVMFindings(t, []jvmFinding{
		{"Feed only", map[string]string{"settings.gradle.kts": kotlin(feed)}, nil, nil, "settings.gradle.kts points Gradle at Feed acme/jars."},
		{"Kotlin shorthand", map[string]string{"settings.gradle.kts": kotlin("maven(\"" + mavenFeedURL + "\") {\n credentials { username = \"__token__\"; password = System.getenv(\"MAZE_TOKEN\") }\n}")}, nil, nil, ""},
		{"Groovy", map[string]string{"build.gradle": "repositories {\n  maven {\n    url '" + mavenFeedURL + "'\n    credentials {\n      username '__token__'\n      password System.getenv('MAZE_TOKEN')\n    }\n  }\n}"}, nil, nil, ""},
		{"Central beside the Feed", map[string]string{"settings.gradle.kts": kotlin(feed + "\nmavenCentral()\nmavenLocal()")}, nil, []string{bypassWarning}, "settings.gradle.kts takes mavenCentral() from Maven Central, outside Feed acme/jars."},
		{"Central in comments and strings", map[string]string{"settings.gradle.kts": "// repositories { mavenCentral() }\n/* google() */\n" + kotlin(feed+"\n// mavenCentral()\nval x = \"google()\"")}, nil, nil, ""},
		{"plugins and buildscript", map[string]string{"settings.gradle.kts": "pluginManagement { repositories { gradlePluginPortal() } }\n" + kotlin(feed), "build.gradle.kts": "buildscript { repositories { google { content { includeGroup(\"a\") } } ; google() } }"}, nil, []string{bypassWarning, bypassWarning}, "gradlePluginPortal() from the Gradle Plugin Portal"},
		{"another repository in a project", map[string]string{"settings.gradle.kts": "include(\"lib\", \":app:web\")\n" + kotlin(feed), "app/web/build.gradle.kts": "repositories { maven(url = \"https://user:hunter2@repo.example/m2\") }"}, nil, []string{credential, bypassWarning}, "app/web/build.gradle.kts takes repositories.maven from repo.example"},
		{"publishing elsewhere", map[string]string{"build.gradle.kts": "repositories { " + feed + " }\npublishing {\n publications { create<MavenPublication>(\"m\") { pom { url = \"https://acme.example\" ; scm { url.set(\"https://git.example\") } } } }\n repositories { maven { url = uri(\"https://repo.example/releases\") } }\n}"}, nil, nil, ""},
		{"publishing extension", map[string]string{"build.gradle.kts": "configure<PublishingExtension> { repositories { " + feed + " ; maven { url = uri(\"https://repo.example/releases\") } } }"}, nil, nil, "points Gradle at Feed"},
		{"path under the Feed", map[string]string{"build.gradle": "repositories { maven { url = '" + mavenFeedURL + "releases' } }"}, nil, []string{wrongURL}, "a Maven repository is the Feed Base URL itself"},
		{"plain http allowed", map[string]string{"settings.gradle.kts": kotlin("maven {\n url = uri(\"" + strings.Replace(mavenFeedURL, "https", "http", 1) + "\")\n isAllowInsecureProtocol = true\n}")}, nil, []string{wrongURL, insecureWarning}, "sets allowInsecureProtocol in repositories.maven"},
		{"Token in the script", map[string]string{"build.gradle.kts": "repositories { maven { url = uri(\"" + mavenFeedURL + "\"); credentials { password = \"pm_abc123\" } } }"}, nil, []string{literalToken}, ""},
		{"password in the script", map[string]string{"build.gradle.kts": "repositories { maven { url = uri(\"" + mavenFeedURL + "\"); credentials { username = \"u\"; password = \"hunter2\" } } }"}, nil, []string{credential}, "credentials.password"},
		{"password from a property", map[string]string{"build.gradle.kts": "repositories { maven { url = uri(\"" + mavenFeedURL + "\"); credentials { password = \"${property(\"feedPassword\")}\" } } }"}, nil, nil, ""},
		{"gradle.properties", map[string]string{"build.gradle.kts": "repositories { " + feed + " }", "gradle.properties": "# feedPassword=old\norg.gradle.jvmargs=-Xmx2g\nfeedPassword=hunter2\nfeedUsername=__token__\nciToken=pm_abc123\nemptySecret=\n"}, nil, []string{credential, literalToken}, "gradle.properties commits a credential in feedPassword"},
	})
}

func TestJVMRepositoriesWithoutAFeedKeepTheirChoices(t *testing.T) {
	report := offlineReport(t, map[string]string{
		"pom.xml":           pomWith("<repositories>" + mavenRepositoryXML("repository", "spring", "https://repo.spring.io/release") + "</repositories>"),
		".mvn/maven.config": "-Dmaven.wagon.http.ssl.insecure=true",
		"build.gradle.kts":  "repositories { mavenCentral(); maven { url = uri(\"http://lab.example\"); isAllowInsecureProtocol = true } }",
	}, map[string]string{"MAVEN_OPTS": "-Daether.connector.https.securityMode=insecure"})
	if report.Status != StatusNotSetUp || len(problemCodes(report)) != 0 {
		t.Fatalf("status = %s, problems = %v", report.Status, problemCodes(report))
	}
}

func TestComputedJVMSettingsAreReportedAsNotChecked(t *testing.T) {
	report := offlineReport(t, map[string]string{
		"pom.xml":          pomWith("<repositories>" + mavenRepositoryXML("repository", "feed", "${env.FEED_URL}") + "</repositories>"),
		"settings.xml":     "<settings>",
		"build.gradle.kts": "repositories { maven { url = uri(providers.gradleProperty(\"feedUrl\")) }; maven(\"https://$host/x\") }",
	}, nil)
	requireNotChecked(t, report, "maven_dynamic_config", "pom.xml computes the address of repositories.feed")
	requireNotChecked(t, report, "maven_dynamic_config", "settings.xml could not be read as XML")
	requireNotChecked(t, report, "gradle_dynamic_config", "build.gradle.kts computes the address of repositories.maven")

	modules := ""
	for index := range maxMavenModules + 5 {
		modules += fmt.Sprintf("<module>m%d</module>", index)
	}
	requireNotChecked(t, offlineReport(t, map[string]string{"pom.xml": pomWith("<modules>" + modules + "</modules>")}, nil), "file_count", "only the first 64 were read")
}

func TestSettingsFileOfAnotherToolIsNotMaven(t *testing.T) {
	for _, content := range []string{"not xml", "<configuration/>"} {
		report := offlineReport(t, map[string]string{"settings.xml": content}, nil)
		if report.Status != StatusNotSetUp || slices.ContainsFunc(report.NotChecked, func(note NotChecked) bool { return note.Check == "maven_dynamic_config" }) {
			t.Fatalf("%q: %#v", content, report)
		}
	}
}

func TestUnfinishedGradleScriptsEndTheScan(t *testing.T) {
	for _, content := range []string{"repositories {", "}}}", "\"unclosed", "'''", "/* open", "// end", "\\", "repositories { maven { url = \""} {
		parseGradle(content)
	}
}

func TestHTTPProberAsksAMavenFeedForItsRoot(t *testing.T) {
	const paused = `{"code":"credential_paused","detail":"Sign in first."}`
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		username, token, _ := request.BasicAuth()
		if request.Method != http.MethodGet || username != "__token__" {
			t.Errorf("request = %s, username = %q", request.Method, username)
		}
		switch {
		case request.URL.Path == "/acme/absent/":
			writer.WriteHeader(http.StatusUnauthorized)
		case request.URL.Path != "/acme/jars/":
			writer.WriteHeader(http.StatusNotFound)
		case token == "pm_paused":
			writer.WriteHeader(http.StatusUnauthorized)
			_, _ = writer.Write([]byte(paused))
		case token == "pm_publish":
			writer.WriteHeader(http.StatusForbidden)
		case token != "pm_good":
			writer.WriteHeader(http.StatusUnauthorized)
		}
	}))
	defer server.Close()
	domain, err := newPackageClientDomain(server.URL, true)
	if err != nil {
		t.Fatal(err)
	}
	prober := NewHTTPProber(server.Client(), true)
	for _, test := range []struct {
		feed, token string
		want        ProbeOutcome
	}{
		{"jars", "pm_good", ProbeAccepted},
		{"jars", "pm_bad", ProbeTokenRejected},
		{"jars", "pm_publish", ProbeTokenRejected},
		{"jars", "pm_paused", ProbeTokenPaused},
		{"absent", "pm_good", ProbeTokenRejected},
		{"npm", "pm_good", ProbeFeedNotFound},
	} {
		result := prober.Probe(context.Background(), ProbeRequest{Feed: domain.feed("acme", test.feed), Protocol: ProtocolMaven, Token: test.token})
		if result.Outcome != test.want {
			t.Fatalf("%s with %s: %#v", test.feed, test.token, result)
		}
	}
}

func TestRefusedMavenProbeDoesNotSayWhetherTheFeedExists(t *testing.T) {
	prober := &fakeProber{results: map[ArtifactProtocol]ProbeResult{ProtocolMaven: {Outcome: ProbeTokenRejected, StatusCode: 401}}}
	report := runDoctor(t, Config{Dir: writeFixture(t, map[string]string{"settings.xml": settingsWith(feedMirror("*"))})}, map[string]string{"MAZE_TOKEN": "pm_live_secret"}, prober)
	refused := requireCode(t, report, "read_token_rejected", StatusFail)
	if !strings.Contains(refused.Summary, "or no such Feed exists; the answer does not say which") {
		t.Fatalf("summary = %q", refused.Summary)
	}
	forbidCode(t, report, "feed_not_found")
}

func TestMissingTokenForAMavenFeedSaysWhereItGoes(t *testing.T) {
	report := runDoctor(t, Config{Dir: writeFixture(t, map[string]string{"settings.xml": settingsWith(feedMirror("*"))})}, map[string]string{"NPM_TOKEN": "x"}, &fakeProber{})
	if missing := requireCode(t, report, "token_env_missing", StatusFail); !strings.Contains(missing.Remediation, "${env.MAZE_TOKEN}") {
		t.Fatalf("remediation = %q", missing.Remediation)
	}
}

func TestSetupMazeStepInAMavenJobIsAMavenFeed(t *testing.T) {
	workflow := strings.NewReplacer("acme/npm", "acme/jars", "actions/setup-node@v6", "actions/setup-java@v5", "npm ci", "mvn -B verify").Replace(healthyWorkflow)
	report := offlineReport(t, map[string]string{".github/workflows/ci.yml": workflow}, nil)
	if len(report.Feeds) != 1 || report.Feeds[0].Protocol != ProtocolMaven {
		t.Fatalf("Feeds = %#v", report.Feeds)
	}
}
