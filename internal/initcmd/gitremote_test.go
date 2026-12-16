package initcmd

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseGitHubRemoteURL(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want GitRemote
	}{
		{name: "ssh scp syntax with .git", raw: "git@github.com:acme-inc/web.app.git", want: GitRemote{Owner: "acme-inc", Repository: "web.app"}},
		{name: "https with .git", raw: "https://github.com/acme/demo.git", want: GitRemote{Owner: "acme", Repository: "demo"}},
		{name: "https without .git", raw: "https://github.com/acme/demo", want: GitRemote{Owner: "acme", Repository: "demo"}},
		{name: "ssh scheme", raw: "ssh://git@github.com/acme/demo.git", want: GitRemote{Owner: "acme", Repository: "demo"}},
		{name: "non-github host ignored", raw: "https://gitlab.com/acme/demo.git", want: GitRemote{}},
		{name: "invalid owner ignored", raw: "https://github.com/-bad/demo.git", want: GitRemote{}},
		{name: "nested path ignored", raw: "https://github.com/acme/group/demo.git", want: GitRemote{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ParseGitHubRemoteURL(tc.raw)
			if got != tc.want {
				t.Fatalf("ParseGitHubRemoteURL(%q) = %+v, want %+v", tc.raw, got, tc.want)
			}
		})
	}
}

func TestDetectGitHubRemoteWalksUpToGitDirectory(t *testing.T) {
	repo := t.TempDir()
	nested := filepath.Join(repo, "packages", "app")
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatal(err)
	}
	gitDir := filepath.Join(repo, ".git")
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	config := "[core]\n\trepositoryformatversion = 0\n[remote \"upstream\"]\n\turl = https://github.com/other/upstream.git\n[remote \"origin\"]\n\turl = git@github.com:packagemaze/maze-cli.git\n"
	if err := os.WriteFile(filepath.Join(gitDir, "config"), []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}

	got := DetectGitHubRemote(nested)
	want := GitRemote{Owner: "packagemaze", Repository: "maze-cli"}
	if got != want {
		t.Fatalf("DetectGitHubRemote(%q) = %+v, want %+v", nested, got, want)
	}
}

func TestDetectGitHubRemoteFollowsWorktreeGitFile(t *testing.T) {
	base := t.TempDir()
	commonDir := filepath.Join(base, "main.git")
	worktreeGitDir := filepath.Join(commonDir, "worktrees", "feature")
	worktree := filepath.Join(base, "feature")
	for _, dir := range []string{worktreeGitDir, worktree} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(commonDir, "config"), []byte("[remote \"origin\"]\n\turl = https://github.com/acme/service.git\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(worktreeGitDir, "commondir"), []byte("../..\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(worktree, ".git"), []byte("gitdir: "+worktreeGitDir+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	got := DetectGitHubRemote(worktree)
	want := GitRemote{Owner: "acme", Repository: "service"}
	if got != want {
		t.Fatalf("DetectGitHubRemote(%q) = %+v, want %+v", worktree, got, want)
	}
}
