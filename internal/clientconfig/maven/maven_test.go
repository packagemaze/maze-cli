package maven

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/packagemaze/maze-cli/internal/clientconfig"
)

const token = "maze_ci_maven_secret"

type recordedFiles map[string]string

func (files recordedFiles) Write(name string, content []byte) (string, error) {
	files[name] = string(content)
	return filepath.Join("private", filepath.FromSlash(name)), nil
}

type fullDisk struct{}

func (fullDisk) Write(string, []byte) (string, error) { return "", errors.New("disk full") }

func mavenFeed(t *testing.T, path string) clientconfig.Feed {
	t.Helper()
	feed, err := clientconfig.NewFeed(path, "maven", "https://pkg.packagemaze.com/"+path, false)
	if err != nil {
		t.Fatal(err)
	}
	return feed
}

func invocation(mavenArgs string, version string, command ...string) Invocation {
	return Invocation{
		Command:      command,
		LookupEnv:    func(name string) (string, bool) { return mavenArgs, name == "MAVEN_ARGS" && mavenArgs != "" },
		MavenVersion: func(string) string { return version },
	}
}

func TestContributorConfiguresMavenAndCoursier(t *testing.T) {
	files := recordedFiles{}
	contribution, err := Contributor(invocation("-T 4 -s mine.xml", "3.9.16", "mvn", "verify"))(clientconfig.Request{
		Feeds: []clientconfig.Feed{mavenFeed(t, "acme/jvm")}, Token: token, Files: files,
	})
	if err != nil {
		t.Fatal(err)
	}
	set := map[string]string{}
	for _, v := range contribution.Set {
		set[v.Name] = v.Value
		if strings.Contains(v.Value, token) {
			t.Errorf("%s holds the Token", v.Name)
		}
	}
	if args := set["MAVEN_ARGS"]; !strings.HasPrefix(args, "-s "+filepath.Join("private", "maven", "settings.xml")+" -gs "+filepath.Join("private", "maven", "empty-settings.xml")+" ") ||
		!strings.Contains(args, "-Daether.connector.http.preemptiveAuth.packagemaze=true") ||
		!strings.Contains(args, "-Daether.transport.http.preemptiveAuth.packagemaze=true") ||
		!strings.HasSuffix(args, " -T 4 -s mine.xml") {
		t.Errorf("MAVEN_ARGS = %s", args)
	}
	if set["COURSIER_REPOSITORIES"] != "https://pkg.packagemaze.com/acme/jvm" ||
		set["COURSIER_CREDENTIALS"] != "file:///private/coursier/credentials.properties" ||
		set["COURSIER_MIRRORS"] != filepath.Join("private", "coursier", "mirror.properties") {
		t.Errorf("set = %v", set)
	}
	if len(files) != 7 || strings.Contains(files["maven/settings.xml"], token) || !strings.Contains(files["coursier/credentials.properties"], token) {
		t.Errorf("files = %v", files)
	}
	if !strings.Contains(files["gradle/init.gradle"], "repository.authentication { basic(BasicAuthentication) }") {
		t.Errorf("HTTPS Gradle init script missing pre-emptive Basic Auth:\n%s", files["gradle/init.gradle"])
	}
}

func TestContributorOmitsPreemptiveAuthOverHTTP(t *testing.T) {
	feed, err := clientconfig.NewFeed("acme/jvm", "maven", "http://127.0.0.1:8787/acme/jvm", true)
	if err != nil {
		t.Fatal(err)
	}
	files := recordedFiles{}
	contribution, err := Contributor(invocation("", "3.9.16", "mvn", "verify"))(clientconfig.Request{
		Feeds: []clientconfig.Feed{feed}, Token: token, Files: files,
	})
	if err != nil {
		t.Fatal(err)
	}
	set := map[string]string{}
	for _, v := range contribution.Set {
		set[v.Name] = v.Value
	}
	if strings.Contains(set["MAVEN_ARGS"], "preemptiveAuth") {
		t.Errorf("HTTP Feed unexpectedly set preemptiveAuth in MAVEN_ARGS: %s", set["MAVEN_ARGS"])
	}
	if strings.Contains(files["gradle/init.gradle"], "BasicAuthentication") {
		t.Errorf("HTTP Feed unexpectedly enabled BasicAuthentication in Gradle init script:\n%s", files["gradle/init.gradle"])
	}
}

func TestContributorRefusesBeforeItWritesAnything(t *testing.T) {
	one := []clientconfig.Feed{mavenFeed(t, "acme/jvm")}
	insecure := "-Dmaven.wagon.http.ssl.insecure=true"
	for want, test := range map[string]struct {
		feeds      []clientconfig.Feed
		invocation Invocation
	}{
		"one Maven Feed at a time": {append(one, mavenFeed(t, "acme/other")), invocation("", "", "mvn")},
		"not a Maven Feed URL":     {[]clientconfig.Feed{mavenFeed(t, "acme/jvm/maven2")}, invocation("", "", "mvn")},
		"the command sets":         {one, invocation("", "", "mvn", insecure)},
		"MAVEN_ARGS sets":          {one, invocation(insecure, "", "mvn")},
		"the command has -ps":      {one, invocation("", "", "mvn", "-ps", "corp.xml")},
		"MAVEN_ARGS has -is":       {one, invocation("-T 4 -is corp.xml", "", "mvn")},
		"MAVEN_ARGS has -ps":       {one, invocation("-Dfoo=a&b -ps corp.xml", "", "mvn")},
		"Maven 3.8.7 does not":     {one, invocation("", "3.8.7", filepath.Join("opt", "mvn"), "verify")},
	} {
		files := recordedFiles{}
		_, err := Contributor(test.invocation)(clientconfig.Request{Feeds: test.feeds, Token: token, Files: files})
		if err == nil || !strings.Contains(err.Error(), want) || len(files) != 0 || strings.Contains(err.Error(), token) {
			t.Errorf("%s: err = %v, files = %v", want, err, files)
		}
	}
	if _, err := Contributor(invocation("", "3.8.7", "make"))(clientconfig.Request{Feeds: one, Token: token, Files: recordedFiles{}}); err != nil {
		t.Errorf("a command that is not Maven: err = %v", err)
	}
	if _, err := Contributor(invocation("", ""))(clientconfig.Request{Feeds: one, Token: token, Files: fullDisk{}}); err == nil || err.Error() != "disk full" {
		t.Errorf("write failure: err = %v", err)
	}
}

func TestContributorConfiguresSbt(t *testing.T) {
	files := recordedFiles{}
	source := Invocation{LookupEnv: func(name string) (string, bool) { return "-Xmx2g", name == "SBT_OPTS" }}
	contribution, err := Contributor(source)(clientconfig.Request{Feeds: []clientconfig.Feed{mavenFeed(t, "acme/jvm")}, Token: token, Files: files})
	if err != nil {
		t.Fatal(err)
	}
	set := map[string]string{}
	for _, v := range contribution.Set {
		set[v.Name] = v.Value
	}
	if set["SBT_OPTS"] != "-Xmx2g -Dsbt.override.build.repos=true -Dsbt.repository.config="+filepath.Join("private", "sbt", "repositories") ||
		set["SBT_CREDENTIALS"] != filepath.Join("private", "sbt", "credentials") {
		t.Errorf("set = %v", set)
	}
	if !strings.Contains(files["sbt/credentials"], "password="+token) || strings.Contains(files["sbt/repositories"], token) {
		t.Errorf("files = %v", files)
	}
}

func TestContributorGivesGradleItsInitScript(t *testing.T) {
	script := filepath.Join("private", "gradle", "init.gradle")
	for _, test := range []struct {
		command   string
		file      string
		arguments string
		notices   int
	}{
		{"gradle", "", "--init-script " + script, 0},
		{filepath.Join("app", "gradlew"), "build.gradle", "--init-script " + script, 0},
		{"gradlew.bat", "", "--init-script " + script, 0},
		{"make", "", "", 0},
		{"make", "gradlew", "", 1},
		{"make", "settings.gradle.kts", "", 1},
		{"mvn", "build.gradle", "", 0},
	} {
		files := recordedFiles{}
		source := invocation("", "", test.command, "build")
		source.FileExists = func(name string) bool { return name == test.file }
		contribution, err := Contributor(source)(clientconfig.Request{Feeds: []clientconfig.Feed{mavenFeed(t, "acme/jvm")}, Token: token, Files: files})
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(contribution.Arguments, " "); got != test.arguments || len(contribution.Notices) != test.notices {
			t.Errorf("%s with %q: arguments = %q, notices = %q", test.command, test.file, got, contribution.Notices)
		}
		if test.notices == 1 && contribution.Notices[0] != `Gradle calls inside this command need --init-script "$MAZE_GRADLE_INIT_SCRIPT" to use Feed acme/jvm.` {
			t.Errorf("notice = %q", contribution.Notices[0])
		}
		if strings.Contains(files["gradle/init.gradle"], token) {
			t.Error("the init script holds the Token")
		}
	}
}

func TestContributorSaysThatAPublishTokenCannotDownload(t *testing.T) {
	for _, test := range []struct {
		purpose string
		command string
		client  string
	}{
		{"publish", "mvn", "Maven"},
		{"publish", filepath.Join("app", "mvnw"), "Maven"},
		{"publish", "gradle", "Gradle"},
		{"publish", "gradlew.bat", "Gradle"},
		{"publish", "sbt", ""},
		{"publish", "make", ""},
		{"install", "mvn", ""},
		{"docker-build", "gradle", ""},
	} {
		source := invocation("", "", test.command, "publish")
		source.Purpose = test.purpose
		contribution, err := Contributor(source)(clientconfig.Request{Feeds: []clientconfig.Feed{mavenFeed(t, "acme/jvm")}, Token: token, Files: recordedFiles{}})
		if err != nil {
			t.Fatal(err)
		}
		notices := strings.Join(contribution.Notices, "\n")
		if (notices != "") != (test.client != "") || !strings.Contains(notices, test.client) {
			t.Errorf("%s %s: notices = %q", test.purpose, test.command, notices)
		}
	}
}

func TestQuoteForScript(t *testing.T) {
	if got, err := quoteForScript(`C:\Users\Jo Doe\settings.xml`, true); err != nil || got != `"C:\Users\Jo Doe\settings.xml"` {
		t.Errorf("windows: %q, %v", got, err)
	}
	if got, err := quoteForScript("/tmp/a b/settings.xml", false); err == nil || !strings.Contains(err.Error(), "TMPDIR") {
		t.Errorf("space: %q, %v", got, err)
	}
}

func TestFileURL(t *testing.T) {
	if got := fileURL(filepath.FromSlash("/tmp/a b/c.properties")); got != "file:///tmp/a%20b/c.properties" {
		t.Errorf("file URL = %s", got)
	}
	if got := fileURL("C:/Users/c.properties"); got != "file:///C:/Users/c.properties" {
		t.Errorf("file URL = %s", got)
	}
}

func TestInstalledVersionReadsFilesOnly(t *testing.T) {
	root := t.TempDir()
	name, wrapper := "mvn", "mvnw"
	if runtime.GOOS == "windows" {
		name, wrapper = "mvn.cmd", "mvnw.cmd"
	}
	write := func(path string, content string) string {
		t.Helper()
		full := filepath.Join(root, filepath.FromSlash(path))
		if err := errors.Join(os.MkdirAll(filepath.Dir(full), 0o755), os.WriteFile(full, []byte(content), 0o755)); err != nil {
			t.Fatal(err)
		}
		return full
	}
	maven := write("maven/bin/"+name, "")
	if got := InstalledVersion(maven); got != "" {
		t.Errorf("version without an archive = %q", got)
	}
	write("maven/lib/maven-core-3.8.7.jar", "")
	if got := InstalledVersion(maven); got != "3.8.7" {
		t.Errorf("version = %q", got)
	}
	project := write("app/"+wrapper, "")
	write("app/.mvn/wrapper/maven-wrapper.properties", "wrapperVersion=3.3.2\ndistributionUrl=https://repo.maven.apache.org/maven2/org/apache/maven/apache-maven/3.9.9/apache-maven-3.9.9-bin.zip\n")
	if got := InstalledVersion(project); got != "3.9.9" {
		t.Errorf("wrapper version = %q", got)
	}
	if got := InstalledVersion(filepath.Join(root, "missing", name)); got != "" {
		t.Errorf("missing Maven = %q", got)
	}
}
