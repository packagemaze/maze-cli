package nuget

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/packagemaze/maze-cli/internal/clientconfig"
)

const token = "maze_ci_nuget_secret"

type recordedFiles map[string]string

func (files recordedFiles) Write(name string, content []byte) (string, error) {
	files[name] = string(content)
	return filepath.Join("private", filepath.FromSlash(name)), nil
}

type fullDisk struct{}

func (fullDisk) Write(string, []byte) (string, error) { return "", errors.New("disk full") }

func nugetFeed(t *testing.T, path string) clientconfig.Feed {
	t.Helper()
	feed, err := clientconfig.NewFeed(path, "nuget", "https://pkg.packagemaze.com/"+path, false)
	if err != nil {
		t.Fatal(err)
	}
	return feed
}

func TestContributeWritesOneConfigurationForEveryFeed(t *testing.T) {
	files := recordedFiles{}
	contribution, err := Contribute(clientconfig.Request{
		Feeds: []clientconfig.Feed{nugetFeed(t, "acme/nuget"), nugetFeed(t, "acme/other")},
		Token: token,
		Files: files,
	})
	if err != nil {
		t.Fatal(err)
	}
	set := map[string]string{}
	for _, v := range contribution.Set {
		set[v.Name] = v.Value
	}
	if set["RestoreConfigFile"] != filepath.Join("private", "nuget", "NuGet.Config") || set["NUGET_API_KEY"] != token ||
		!strings.Contains(set["NuGetPackageSourceCredentials_packagemaze"], token) ||
		!strings.Contains(set["NuGetPackageSourceCredentials_packagemaze_2"], token) {
		t.Errorf("set = %v", set)
	}
	config := files["nuget/NuGet.Config"]
	if len(files) != 1 || strings.Contains(config, token) ||
		!strings.Contains(config, `"https://pkg.packagemaze.com/acme/nuget/v3/index.json"`) ||
		!strings.Contains(config, `"https://pkg.packagemaze.com/acme/other/v3/index.json"`) {
		t.Errorf("files = %v", files)
	}
	if strings.Join(contribution.Clear, " ") != "RestoreSources RestoreAdditionalProjectSources" {
		t.Errorf("cleared = %v", contribution.Clear)
	}
}

func TestContributeReportsWhatItCannotConfigure(t *testing.T) {
	files := recordedFiles{}
	if _, err := Contribute(clientconfig.Request{Feeds: []clientconfig.Feed{nugetFeed(t, "acme/nuget/v3")}, Token: token, Files: files}); err == nil || !strings.Contains(err.Error(), "not a NuGet Feed URL") || len(files) != 0 {
		t.Errorf("err = %v, files = %v", err, files)
	}
	if _, err := Contribute(clientconfig.Request{Feeds: []clientconfig.Feed{nugetFeed(t, "acme/nuget")}, Token: token, Files: fullDisk{}}); err == nil || err.Error() != "disk full" {
		t.Errorf("err = %v", err)
	}
}
