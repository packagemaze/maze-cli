package initcmd

import (
	"bufio"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// GitRemote holds a detected GitHub repository owner and name from local git config.
type GitRemote struct {
	Owner      string
	Repository string
}

var (
	githubOwnerPattern      = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$`)
	githubRepositoryPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
)

// DetectGitHubRemote reads the local repository's git config (walking up from
// startDir) and extracts the GitHub owner and repository from remote "origin".
// It never runs external commands and returns an empty GitRemote when absent or non-GitHub.
func DetectGitHubRemote(startDir string) GitRemote {
	if strings.TrimSpace(startDir) == "" {
		return GitRemote{}
	}
	configPath := findGitConfigPath(startDir)
	if configPath == "" {
		return GitRemote{}
	}
	raw, err := os.ReadFile(configPath)
	if err != nil {
		return GitRemote{}
	}
	remoteURL := extractOriginRemoteURL(string(raw))
	return ParseGitHubRemoteURL(remoteURL)
}

// ParseGitHubRemoteURL extracts a validated GitHub owner and repository from
// HTTPS or SSH remote URLs pointing at github.com.
func ParseGitHubRemoteURL(raw string) GitRemote {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return GitRemote{}
	}
	var pathPart string
	switch {
	case strings.HasPrefix(trimmed, "git@github.com:"):
		pathPart = strings.TrimPrefix(trimmed, "git@github.com:")
	case strings.Contains(trimmed, "://"):
		parsed, err := url.Parse(trimmed)
		if err != nil || !strings.EqualFold(parsed.Hostname(), "github.com") {
			return GitRemote{}
		}
		pathPart = strings.TrimPrefix(parsed.Path, "/")
	default:
		return GitRemote{}
	}
	pathPart = strings.TrimSuffix(strings.Trim(pathPart, "/"), ".git")
	owner, repo, ok := strings.Cut(pathPart, "/")
	if !ok || strings.Contains(repo, "/") {
		return GitRemote{}
	}
	if !githubOwnerPattern.MatchString(owner) || !githubRepositoryPattern.MatchString(repo) {
		return GitRemote{}
	}
	return GitRemote{Owner: owner, Repository: repo}
}

func findGitConfigPath(startDir string) string {
	dir, err := filepath.Abs(startDir)
	if err != nil {
		return ""
	}
	for {
		dotGit := filepath.Join(dir, ".git")
		info, err := os.Stat(dotGit)
		if err == nil {
			if info.IsDir() {
				return filepath.Join(dotGit, "config")
			}
			return configPathFromGitFile(dir, dotGit)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return ""
		}
		dir = parent
	}
}

func configPathFromGitFile(repoDir string, dotGitFile string) string {
	content, err := os.ReadFile(dotGitFile)
	if err != nil {
		return ""
	}
	line := strings.TrimSpace(string(content))
	if !strings.HasPrefix(line, "gitdir:") {
		return ""
	}
	gitDir := strings.TrimSpace(strings.TrimPrefix(line, "gitdir:"))
	if gitDir == "" {
		return ""
	}
	if !filepath.IsAbs(gitDir) {
		gitDir = filepath.Join(repoDir, gitDir)
	}
	// Linked worktrees store shared remotes in the common git directory.
	if commonRaw, err := os.ReadFile(filepath.Join(gitDir, "commondir")); err == nil {
		commonRel := strings.TrimSpace(string(commonRaw))
		if commonRel != "" {
			commonDir := commonRel
			if !filepath.IsAbs(commonDir) {
				commonDir = filepath.Join(gitDir, commonDir)
			}
			commonConfig := filepath.Join(commonDir, "config")
			if _, statErr := os.Stat(commonConfig); statErr == nil {
				return commonConfig
			}
		}
	}
	return filepath.Join(gitDir, "config")
}

func extractOriginRemoteURL(configContent string) string {
	scanner := bufio.NewScanner(strings.NewReader(configContent))
	inOrigin := false
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			inOrigin = isOriginRemoteSection(line)
			continue
		}
		if !inOrigin {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if ok && strings.EqualFold(strings.TrimSpace(key), "url") {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func isOriginRemoteSection(header string) bool {
	inner := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(header, "["), "]"))
	kind, rest, ok := strings.Cut(inner, " ")
	if !ok || !strings.EqualFold(strings.TrimSpace(kind), "remote") {
		return false
	}
	name := strings.Trim(strings.TrimSpace(rest), `"`)
	return name == "origin"
}
