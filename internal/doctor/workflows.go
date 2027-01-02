package doctor

import (
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/packagemaze/maze-cli/internal/servertext"
)

const (
	setupMazeAction   = "packagemaze/setup-maze"
	maxSetupMazeFeeds = 64
)

func isWorkflowFile(name string) bool {
	return strings.HasSuffix(name, ".yml") || strings.HasSuffix(name, ".yaml")
}

// readWorkflows finds GitHub Actions jobs that mint a Token with setup-maze and
// checks the one permission that exchange depends on.
func readWorkflows(p *project, domain packageClientDomain) reading {
	var result reading
	files, _ := p.matching(path.Join(".github", "workflows"), isWorkflowFile)
	for _, file := range files {
		result.merge(readWorkflow(file, domain))
	}
	return result
}

type setupMazeFeedEntry struct {
	slug      string
	fromFeeds bool
}

func setupMazeFeedEntries(with map[string]any) []setupMazeFeedEntry {
	var entries []setupMazeFeedEntry
	seen := map[string]bool{}
	add := func(raw string, fromFeeds bool) {
		slug := strings.TrimSpace(raw)
		if slug == "" || seen[slug] || len(entries) >= maxSetupMazeFeeds {
			return
		}
		seen[slug] = true
		entries = append(entries, setupMazeFeedEntry{slug: slug, fromFeeds: fromFeeds})
	}
	if single := asString(with["feed"]); single != "" {
		add(single, false)
	}
	for _, raw := range asStrings(with["feeds"]) {
		for _, item := range strings.FieldsFunc(raw, func(r rune) bool {
			return r == '\n' || r == '\r' || r == ','
		}) {
			add(item, true)
		}
	}
	return entries
}

func readWorkflow(file projectFile, domain packageClientDomain) reading {
	var result reading
	safePath := servertext.Line(file.path)
	workflow := asMap(parseYAML(file.content))
	workflowGrantsIDToken := grantsIDToken(workflow["permissions"])
	jobs := asMap(workflow["jobs"])
	for _, jobName := range sortedKeys(jobs) {
		job := asMap(jobs[jobName])
		steps := asList(job["steps"])
		jobProtocols := workflowJobProtocols(steps)
		hexJob := slices.Contains(jobProtocols, ProtocolHex)
		usesSetupMaze := false
		for _, stepValue := range steps {
			step := asMap(stepValue)
			uses := asString(step["uses"])
			if uses != setupMazeAction && !strings.HasPrefix(uses, setupMazeAction+"@") {
				continue
			}
			usesSetupMaze = true
			with := asMap(step["with"])
			entries := setupMazeFeedEntries(with)
			if len(entries) == 0 {
				continue
			}
			purpose := servertext.Line(asString(with["purpose"]))
			if purpose == "" {
				purpose = "install"
			}
			for _, entry := range entries {
				protocol, ambiguous := workflowStepProtocol(steps, step, with, jobProtocols, entry.fromFeeds)
				setting := "setup-maze feed (" + purpose + ")"
				if entry.fromFeeds {
					setting = "setup-maze feeds (" + purpose + ")"
				}
				declaration := Declaration{
					Source:            safePath,
					Client:            githubActionsClient,
					Protocol:          protocol,
					Setting:           setting,
					URL:               servertext.Line(redactURL(entry.slug)),
					hexJob:            hexJob && !entry.fromFeeds,
					ambiguousProtocol: ambiguous,
				}
				if feed, ok := domain.feedFromSlug(entry.slug); ok {
					declaration.Feed = &feed
					declaration.URL = feed.BaseURL
				}
				result.declare(declaration)
			}
		}
		if usesSetupMaze && !workflowGrantsIDToken && !grantsIDToken(job["permissions"]) {
			result.add(check(
				"ci_missing_id_token_permission",
				StatusFail,
				fmt.Sprintf("%s runs %s without permissions.id-token: write, so GitHub Actions issues no OIDC token and setup-maze cannot mint a PackageMaze Token.", safePath, setupMazeAction),
				fmt.Sprintf("Add permissions with id-token: write (and contents: read) to the workflow or that job, and make sure the Feed has a CI access rule for this repository. See %s", DocsSetUpCI),
			).at(safePath))
		}
	}
	return result
}

func grantsIDToken(permissions any) bool {
	if text, ok := permissions.(string); ok {
		return strings.TrimSpace(text) == "write-all"
	}
	return asString(asMap(permissions)["id-token"]) == "write"
}

func stepProtocols(step map[string]any) []ArtifactProtocol {
	uses := strings.ToLower(asString(step["uses"]))
	run := asString(step["run"])
	text := uses + "\n" + strings.ToLower(run)
	var protocols []ArtifactProtocol
	if strings.Contains(text, "setup-node") || strings.Contains(text, "npm ") || strings.Contains(text, "pnpm") || strings.Contains(text, "yarn") || strings.Contains(text, "bun ") {
		protocols = append(protocols, ProtocolNpm)
	}
	if strings.Contains(text, "setup-python") || strings.Contains(text, "setup-uv") || strings.Contains(text, "pip ") || strings.Contains(text, "uv ") || strings.Contains(text, "poetry") || strings.Contains(text, "pdm ") || strings.Contains(text, "twine") {
		protocols = append(protocols, ProtocolPyPI)
	}
	if strings.Contains(uses, "setup-beam") || commandClients(run).any() {
		protocols = append(protocols, ProtocolHex)
	}
	if strings.Contains(text, "setup-dotnet") || strings.Contains(text, "setup-nuget") || strings.Contains(text, "dotnet ") || strings.Contains(text, "nuget ") || strings.Contains(text, "msbuild ") {
		protocols = append(protocols, ProtocolNuGet)
	}
	if strings.Contains(text, "setup-java") || strings.Contains(text, "setup-gradle") || strings.Contains(text, "mvn") || strings.Contains(text, "gradle") {
		protocols = append(protocols, ProtocolMaven)
	}
	return protocols
}

func workflowJobProtocols(steps []any) []ArtifactProtocol {
	var protocols []ArtifactProtocol
	for _, stepValue := range steps {
		for _, protocol := range stepProtocols(asMap(stepValue)) {
			if !slices.Contains(protocols, protocol) {
				protocols = append(protocols, protocol)
			}
		}
	}
	return protocols
}

func workflowStepProtocol(steps []any, step map[string]any, with map[string]any, jobProtocols []ArtifactProtocol, fromFeeds bool) (ArtifactProtocol, bool) {
	if fromFeeds {
		return ProtocolUnknown, true
	}
	if len(jobProtocols) == 1 {
		if jobProtocols[0] == ProtocolHex {
			return ProtocolUnknown, false
		}
		return jobProtocols[0], false
	}
	if referenced := stepOutputProtocols(steps, asString(step["id"])); len(referenced) == 1 {
		return referenced[0], false
	}
	if protocol := secretIDProtocol(asString(with["secret-id"])); protocol != ProtocolUnknown {
		return protocol, false
	}
	return ProtocolUnknown, true
}

func stepOutputProtocols(steps []any, stepID string) []ArtifactProtocol {
	if stepID == "" {
		return nil
	}
	needle := "steps." + strings.ToLower(stepID) + ".outputs."
	var protocols []ArtifactProtocol
	add := func(protocol ArtifactProtocol) {
		if protocol != ProtocolUnknown && !slices.Contains(protocols, protocol) {
			protocols = append(protocols, protocol)
		}
	}
	for _, stepValue := range steps {
		other := asMap(stepValue)
		referenced := strings.Contains(strings.ToLower(asString(other["run"])), needle)
		for key, value := range asMap(other["env"]) {
			if valueContainsNeedle(value, needle) {
				referenced = true
				add(envKeyProtocol(key))
			}
		}
		for _, value := range asMap(other["with"]) {
			if valueContainsNeedle(value, needle) {
				referenced = true
			}
		}
		if referenced {
			for _, protocol := range stepProtocols(other) {
				add(protocol)
			}
		}
	}
	return protocols
}

func valueContainsNeedle(value any, needle string) bool {
	for _, text := range asStrings(value) {
		if strings.Contains(strings.ToLower(text), needle) {
			return true
		}
	}
	return false
}

func envKeyProtocol(key string) ArtifactProtocol {
	upper := strings.ToUpper(strings.TrimSpace(key))
	switch {
	case upper == "NODE_AUTH_TOKEN" || upper == "NPM_TOKEN" || strings.HasPrefix(upper, "NPM_CONFIG_") || strings.HasPrefix(upper, "YARN_"):
		return ProtocolNpm
	case strings.HasPrefix(upper, "UV_") || strings.HasPrefix(upper, "PIP_") || strings.HasPrefix(upper, "POETRY_") || strings.HasPrefix(upper, "PDM_") || strings.HasPrefix(upper, "TWINE_"):
		return ProtocolPyPI
	case strings.HasPrefix(upper, "HEX_"):
		return ProtocolHex
	case strings.HasPrefix(upper, "NUGET_") || strings.HasPrefix(upper, "NUGETPACKAGESOURCECREDENTIALS_"):
		return ProtocolNuGet
	case strings.HasPrefix(upper, "MAVEN_") || strings.HasPrefix(upper, "GRADLE_"):
		return ProtocolMaven
	default:
		return ProtocolUnknown
	}
}

func secretIDProtocol(secretID string) ArtifactProtocol {
	if secretID == "" {
		return ProtocolUnknown
	}
	tokens := strings.FieldsFunc(strings.ToLower(secretID), func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9')
	})
	var matched ArtifactProtocol
	for _, token := range tokens {
		var candidate ArtifactProtocol
		switch token {
		case "npm", "pnpm", "yarn", "bun":
			candidate = ProtocolNpm
		case "pypi", "pip", "uv", "poetry", "pdm", "python":
			candidate = ProtocolPyPI
		case "hex", "mix", "rebar", "rebar3":
			candidate = ProtocolHex
		case "nuget", "dotnet":
			candidate = ProtocolNuGet
		case "maven", "gradle":
			candidate = ProtocolMaven
		}
		if candidate == ProtocolUnknown {
			continue
		}
		if matched != ProtocolUnknown && matched != candidate {
			return ProtocolUnknown
		}
		matched = candidate
	}
	return matched
}

// settleSetupMazeProtocols resolves setup-maze workflow declarations using
// unambiguous non-workflow client configurations (all Artifact Protocols) and
// single-protocol Hex job evidence.
func settleSetupMazeProtocols(declarations []Declaration) {
	nonWorkflow := map[string][]ArtifactProtocol{}
	for _, declaration := range declarations {
		if declaration.Feed == nil || declaration.Client == githubActionsClient || declaration.Protocol == ProtocolUnknown {
			continue
		}
		slug := declaration.Feed.Slug()
		if !slices.Contains(nonWorkflow[slug], declaration.Protocol) {
			nonWorkflow[slug] = append(nonWorkflow[slug], declaration.Protocol)
		}
	}
	for index := range declarations {
		declaration := &declarations[index]
		if declaration.Feed == nil || declaration.Client != githubActionsClient {
			continue
		}
		known := nonWorkflow[declaration.Feed.Slug()]
		switch {
		case len(known) == 1 && (declaration.Protocol == ProtocolUnknown || known[0] == ProtocolHex || known[0] == ProtocolNuGet || known[0] == ProtocolMaven):
			declaration.Protocol = known[0]
			declaration.ambiguousProtocol = false
		case len(known) == 0 && declaration.Protocol == ProtocolUnknown && declaration.hexJob && !declaration.ambiguousProtocol:
			declaration.Protocol = ProtocolHex
		}
	}
}
