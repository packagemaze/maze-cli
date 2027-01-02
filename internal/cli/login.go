package cli

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/packagemaze/maze-cli/internal/auth"
	"github.com/packagemaze/maze-cli/internal/endpoint"
	"github.com/packagemaze/maze-cli/internal/login"
	"github.com/packagemaze/maze-cli/internal/servertext"
)

func newLoginCommand(deps auth.Dependencies, loginDeps login.Dependencies) *cobra.Command {
	var config login.Config
	var baseURL string
	command := &cobra.Command{
		Use:   "login",
		Short: "Get a PackageMaze Token for this machine by approving it in your browser",
		Long: "Ask PackageMaze for a Token, open the approval page in your browser, and wait while you approve it there. " +
			"The Token Secret is saved in your OS keyring (never in plaintext on disk) and non-secret profile metadata is saved in your user config directory; it is never printed.\n\n" +
			"For a person's machine only. CI jobs and sandboxes sign in with maze auth exchange-oidc instead.",
		Example: "  maze auth login --org your-org\n" +
			"  maze auth login --org your-org --feed npm --feed pypi --purpose publish --profile release",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			env := deps.Env
			if env == nil {
				env = auth.DefaultDependencies().Env
			}
			if config.APIURL == "" {
				base, _ := env("MAZE_BASE_URL")
				config.APIURL = strings.TrimRight(firstSet(baseURL, base, auth.DefaultBaseURL), "/") + "/v1"
			}
			if err := endpoint.ValidateURL("api-url", config.APIURL, config.AllowInsecureLocalhost); err != nil {
				return err
			}
			config.PackageClientURL = endpoint.ResolvePackageClientURL(config.PackageClientURL, env)
			if err := endpoint.ValidateURL("package-client-url", config.PackageClientURL, config.AllowInsecureLocalhost); err != nil {
				return err
			}
			runDeps := loginDeps
			runDeps.Stderr = cmd.ErrOrStderr()
			if runDeps.HTTPClient == nil {
				runDeps.HTTPClient = deps.HTTPClient
			}
			result, err := login.Run(cmd.Context(), config, runDeps)
			if err != nil {
				return err
			}
			keyringSuffix := ""
			if strings.TrimSpace(result.KeyringName) != "" {
				keyringSuffix = fmt.Sprintf(" in %s", servertext.Line(result.KeyringName))
			}
			if _, err := fmt.Fprintf(
				cmd.OutOrStdout(),
				"Token for Organization %s saved to profile %s%s.\n",
				organizationLabel(result.Organization),
				servertext.Line(result.Profile),
				keyringSuffix,
			); err != nil {
				return err
			}
			printLoginNextSteps(cmd.ErrOrStderr(), result)
			return nil
		},
	}
	flags := command.Flags()
	flags.StringVar(&config.Organization, "org", "", "PackageMaze Organization slug")
	flags.StringArrayVar(&config.Feeds, "feed", nil, "Feed name, or `org/feed`; repeat for several. Default: every Feed of the Organization")
	flags.StringVar(&config.Purpose, "purpose", "install", "install (Read) or publish (Read and publish)")
	flags.StringVar(&config.Profile, "profile", "", "Profile to save the Token to (default: the Organization slug)")
	flags.StringVar(&config.TokenName, "token-name", "", "Token name shown in PackageMaze (default: maze CLI on <hostname>)")
	flags.BoolVar(&config.NoBrowser, "no-browser", false, "Print the approval URL without opening a browser")
	flags.StringVar(&baseURL, "base-url", "", "PackageMaze API Domain base URL (default: MAZE_BASE_URL, else https://api.packagemaze.com)")
	flags.StringVar(&config.APIURL, "api-url", "", "Full PackageMaze API root URL override (default: {base-url}/v1)")
	flags.StringVar(&config.PackageClientURL, "package-client-url", "", endpoint.PackageClientURLFlagHelp+"; saved with the profile so maze publish and maze auth use it only there")
	flags.BoolVar(&config.AllowInsecureLocalhost, "allow-insecure-localhost", false, "Allow http URLs only for localhost development")
	_ = command.MarkFlagRequired("org")
	return command
}

func organizationLabel(organization login.Organization) string {
	name := servertext.Line(organization.Name)
	slug := servertext.Line(organization.Slug)
	if name == "" || name == slug {
		return slug
	}
	return fmt.Sprintf("%s (%s)", name, slug)
}

func firstSet(values ...string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func printLoginNextSteps(stderr interface{ Write([]byte) (int, error) }, result login.Result) {
	if stderr == nil {
		return
	}
	slug := servertext.Line(result.Organization.Slug)
	hasPyPI := false
	for _, feed := range result.Feeds {
		if strings.EqualFold(feed.ArtifactProtocol, "pypi") && feed.FeedBaseURL != "" {
			hasPyPI = true
			break
		}
	}
	if hasPyPI && result.NativePyPIKeyring {
		_, _ = fmt.Fprintln(stderr, "PyPI Feed credentials were saved to your OS keyring for native pip and uv keyring support.")
	} else if !result.NativePyPIKeyring {
		_, _ = fmt.Fprintln(stderr, "Note: this keyring stores the Token in memory only (cleared on logout or reboot) and is not read by Python's keyring.")
	}
	_, _ = fmt.Fprintf(stderr, "Deliver MAZE_TOKEN to a single command:\n  maze auth exec --org %s -- <command>\n", slug)
	_, _ = fmt.Fprintf(stderr, "Or export MAZE_TOKEN in your shell (for tools configured to read ${MAZE_TOKEN}):\n  eval \"$(maze auth env --org %s)\"\n", slug)
	_, _ = fmt.Fprintf(stderr, "Or read the raw Token (add --output-file <path> to write a mode-0600 file):\n  maze auth token --org %s\n", slug)
	_, _ = fmt.Fprintln(stderr, "Configure your package client with your Feed URL and Token: https://www.packagemaze.com/docs/")
}
