package doctor

import (
	"sort"
	"strings"

	"github.com/packagemaze/maze-cli/internal/tokensource"
)

type Status string

const (
	StatusPass     Status = "pass"
	StatusWarning  Status = "warning"
	StatusFail     Status = "fail"
	StatusNotSetUp Status = "not_set_up"
)

type ArtifactProtocol string

const (
	ProtocolNpm     ArtifactProtocol = "npm"
	ProtocolPyPI    ArtifactProtocol = "pypi"
	ProtocolHex     ArtifactProtocol = "hex"
	ProtocolNuGet   ArtifactProtocol = "nuget"
	ProtocolMaven   ArtifactProtocol = "maven"
	ProtocolUnknown ArtifactProtocol = ""
)

const (
	DocsFixAFailingInstall = "https://www.packagemaze.com/docs/fix-a-failing-install/"
	DocsAgentQuickstart    = "https://www.packagemaze.com/docs/agent-quickstart/"
	DocsSetUpNpmAndPnpm    = "https://www.packagemaze.com/docs/set-up-npm-and-pnpm/"
	DocsSetUpPipUvPoetry   = "https://www.packagemaze.com/docs/set-up-pip-uv-and-poetry/"
	DocsSetUpCI            = "https://www.packagemaze.com/docs/set-up-ci/"
	DocsHexConfig          = "https://hex.hexdocs.pm/Mix.Tasks.Hex.Config.html"
	DocsHexRepositories    = "https://hex.hexdocs.pm/Mix.Tasks.Hex.Repo.html"
	DocsRebar3Hex          = "https://rebar3.org/docs/package_management/hex_package_management/"
)

const (
	githubActionsClient     = "github-actions"
	environmentSourcePrefix = "env:"
)

// Feed is one PackageMaze Feed named by a repository's configuration. BaseURL
// is the Feed Base URL with its trailing slash.
type Feed struct {
	Organization string `json:"organization"`
	Name         string `json:"name"`
	BaseURL      string `json:"feed_base_url"`
}

func (f Feed) Slug() string {
	return f.Organization + "/" + f.Name
}

func (f Feed) SimpleURL() string {
	return f.BaseURL + "simple/"
}

func (f Feed) LegacyURL() string {
	return f.BaseURL + "legacy/"
}

// HexRepositoryURL is the Feed as a Hex repository. It has no trailing slash
// because Hex clients add their own before each path.
func (f Feed) HexRepositoryURL() string {
	return strings.TrimSuffix(f.BaseURL, "/")
}

func (f Feed) HexAPIURL() string {
	return f.BaseURL + "api"
}

func (f Feed) HexPublicKeyURL() string {
	return f.BaseURL + "public_key"
}

// NuGetServiceIndexURL is the Feed as a NuGet package source.
func (f Feed) NuGetServiceIndexURL() string {
	return f.BaseURL + "v3/index.json"
}

// Declaration is one place a package client is told where to install from or
// publish to: a setting in a committed file, an environment variable, or a
// setup-maze step in a workflow. URL never carries credentials.
type Declaration struct {
	Source   string           `json:"source"`
	Client   string           `json:"client"`
	Protocol ArtifactProtocol `json:"artifact_protocol"`
	Setting  string           `json:"setting"`
	URL      string           `json:"url,omitempty"`
	Feed     *Feed            `json:"feed,omitempty"`

	// hexJob marks a setup-maze step whose job runs Mix or Rebar3.
	hexJob bool
	// ambiguousProtocol marks a workflow setup-maze step whose protocol could
	// not be determined unambiguously (for example a polyglot job or feeds: input).
	ambiguousProtocol bool
}

// committed says whether a repository file, rather than a workflow step or the
// environment, names this Feed.
func (d Declaration) committed() bool {
	return d.Feed != nil && d.Client != githubActionsClient && !strings.HasPrefix(d.Source, environmentSourcePrefix)
}

type Check struct {
	Code        string `json:"code"`
	Status      Status `json:"status"`
	Summary     string `json:"summary"`
	Remediation string `json:"remediation"`
	Feed        string `json:"feed,omitempty"`
	Source      string `json:"source,omitempty"`
}

type NotChecked struct {
	Check  string `json:"check"`
	Reason string `json:"reason"`
}

type TokenStatus struct {
	Env               string              `json:"env"`
	Present           bool                `json:"present"`
	EnvEmpty          bool                `json:"env_empty,omitempty"`
	Organizations     []OrganizationToken `json:"organizations,omitempty"`
	ClientCredentials []string            `json:"client_credentials,omitempty"`
}

// OrganizationToken says which Token the Feeds of one Organization use; no Source means none.
type OrganizationToken struct {
	Organization string              `json:"organization"`
	Source       *tokensource.Origin `json:"source,omitempty"`
}

type FeedReport struct {
	Feed
	Protocol ArtifactProtocol `json:"artifact_protocol"`
	Sources  []string         `json:"sources"`
}

type Report struct {
	Directory     string        `json:"directory"`
	Status        Status        `json:"status"`
	Feeds         []FeedReport  `json:"feeds"`
	Configuration []Declaration `json:"configuration"`
	Token         TokenStatus   `json:"token"`
	Checks        []Check       `json:"checks"`
	NotChecked    []NotChecked  `json:"not_checked,omitempty"`
	NextStep      string        `json:"next_step"`
	Docs          []string      `json:"docs"`

	// projectRead says files of a client were read that can have findings even
	// when no Feed is in effect.
	projectRead bool
}

func (r Report) Failed() bool {
	return r.Status == StatusFail
}

func check(code string, status Status, summary string, remediation string) Check {
	return Check{Code: code, Status: status, Summary: summary, Remediation: remediation}
}

func (c Check) at(source string) Check {
	c.Source = source
	return c
}

func (c Check) forFeed(feed Feed) Check {
	c.Feed = feed.Slug()
	return c
}

var statusRank = map[Status]int{StatusFail: 0, StatusWarning: 1, StatusPass: 2}

func sortChecks(checks []Check) {
	sort.SliceStable(checks, func(i, j int) bool {
		return statusRank[checks[i].Status] < statusRank[checks[j].Status]
	})
}

func overallStatus(checks []Check) Status {
	status := StatusPass
	for _, item := range checks {
		if item.Status == StatusFail {
			return StatusFail
		}
		if item.Status == StatusWarning {
			status = StatusWarning
		}
	}
	return status
}

func countStatus(checks []Check, status Status) int {
	count := 0
	for _, item := range checks {
		if item.Status == status {
			count++
		}
	}
	return count
}
