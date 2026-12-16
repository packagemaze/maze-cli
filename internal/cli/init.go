package cli

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/packagemaze/maze-cli/internal/auth"
	"github.com/packagemaze/maze-cli/internal/endpoint"
	"github.com/packagemaze/maze-cli/internal/initcmd"
	"github.com/packagemaze/maze-cli/internal/login"
	"github.com/packagemaze/maze-cli/internal/servertext"
)

func newInitCommand(deps auth.Dependencies, initDeps initcmd.Dependencies) *cobra.Command {
	var config initcmd.Config
	var baseURL string
	command := &cobra.Command{
		Use:   "init",
		Short: "Sign in to PackageMaze and save an install Token in your OS keyring",
		Long: "Sign in to PackageMaze from your browser, connect or choose an Organization, approve a Token for this machine, and save the Token Secret in your OS keyring (never in plaintext on disk).\n\n" +
			"For a person's machine only. CI jobs and sandboxes sign in with maze auth exchange-oidc instead.",
		Example: "  maze init\n" +
			"  maze init --org your-org\n" +
			"  maze init --device --json",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			env := deps.Env
			if env == nil {
				env = auth.DefaultDependencies().Env
			}
			resolvedBase := firstSet(baseURL, envValue(env, "MAZE_BASE_URL"), auth.DefaultBaseURL)
			if config.APIURL == "" {
				config.APIURL = strings.TrimRight(resolvedBase, "/") + "/v1"
			}
			if err := endpoint.ValidateURL("api-url", config.APIURL, config.AllowInsecureLocalhost); err != nil {
				return err
			}
			config.WebURL = initcmd.ResolveWebURL(config.WebURL, resolvedBase, env)
			if err := endpoint.ValidateURL("web-url", config.WebURL, config.AllowInsecureLocalhost); err != nil {
				return err
			}
			config.PackageClientURL = endpoint.ResolvePackageClientURL(config.PackageClientURL, env)
			if err := endpoint.ValidateURL("package-client-url", config.PackageClientURL, config.AllowInsecureLocalhost); err != nil {
				return err
			}

			runDeps := initDeps
			runDeps.Env = env
			runDeps.Stderr = cmd.ErrOrStderr()
			if runDeps.Login.HTTPClient == nil {
				runDeps.Login.HTTPClient = deps.HTTPClient
			}
			if deps.ConfigDir != nil && runDeps.Login.ConfigDir == nil {
				runDeps.Login.ConfigDir = deps.ConfigDir
			}
			if deps.SecretStore != nil && runDeps.Login.SecretStore == nil {
				runDeps.Login.SecretStore = deps.SecretStore
			}

			outcome, err := initcmd.Run(cmd.Context(), config, runDeps)
			if err != nil {
				return err
			}
			return writeInitOutcome(cmd, config.JSON, outcome)
		},
	}

	flags := command.Flags()
	flags.StringVar(&config.Organization, "org", "", "PackageMaze Organization slug (skips browser Organization setup when already known)")
	flags.StringArrayVar(&config.Feeds, "feed", nil, "Feed name, or `org/feed`; repeat for several. Default: every Feed of the Organization")
	flags.StringVar(&config.Purpose, "purpose", "install", "install (Read) or publish (Read and publish)")
	flags.StringVar(&config.Profile, "profile", "", "Profile to save the Token to (default: the Organization slug)")
	flags.StringVar(&config.TokenName, "token-name", "", "Token name shown in PackageMaze (default: maze CLI on <hostname>)")
	flags.BoolVar(&config.NoBrowser, "no-browser", false, "Print URLs without opening a browser")
	flags.BoolVar(&config.Device, "device", false, "Alias for --no-browser; print URLs to open on another device or browser")
	flags.BoolVar(&config.Agent, "agent", false, "Format browser handoff guidance for coding agents")
	flags.BoolVar(&config.JSON, "json", false, "Print structured JSON output to stdout")
	flags.DurationVar(&config.Timeout, "timeout", initcmd.DefaultTimeout, "Maximum time to wait for browser sign-in and Token approval")
	flags.StringVar(&baseURL, "base-url", "", "PackageMaze API Domain base URL (default: MAZE_BASE_URL, else https://api.packagemaze.com)")
	flags.StringVar(&config.APIURL, "api-url", "", "Full PackageMaze API root URL override (default: {base-url}/v1)")
	flags.StringVar(&config.WebURL, "web-url", "", initcmd.WebURLFlagHelp)
	flags.StringVar(&config.PackageClientURL, "package-client-url", "", endpoint.PackageClientURLFlagHelp)
	flags.BoolVar(&config.AllowInsecureLocalhost, "allow-insecure-localhost", false, "Allow http URLs only for localhost development")
	return command
}

func writeInitOutcome(cmd *cobra.Command, asJSON bool, outcome initcmd.Outcome) error {
	if asJSON {
		encoder := json.NewEncoder(cmd.OutOrStdout())
		encoder.SetEscapeHTML(false)
		if err := encoder.Encode(outcome); err != nil {
			return err
		}
		if outcome.ExitCode != 0 {
			return &ExitError{Code: outcome.ExitCode}
		}
		return nil
	}
	if outcome.ExitCode != 0 {
		_, _ = fmt.Fprintln(cmd.ErrOrStderr(), servertext.Line(outcome.Message))
		return &ExitError{Code: outcome.ExitCode}
	}
	if outcome.Organization != nil {
		orgName := signedInOrgDisplay(*outcome.Organization)
		userLogin := servertext.Line(outcome.UserLogin)
		if userLogin != "" {
			if _, err := fmt.Fprintf(cmd.OutOrStdout(), "Signed in as %s · %s\n", userLogin, orgName); err != nil {
				return err
			}
		} else {
			if _, err := fmt.Fprintf(cmd.OutOrStdout(), "Signed in · %s\n", orgName); err != nil {
				return err
			}
		}
		printLoginNextSteps(cmd.ErrOrStderr(), login.Result{
			Organization:      *outcome.Organization,
			Profile:           outcome.Profile,
			UserLogin:         outcome.UserLogin,
			Feeds:             outcome.Feeds,
			KeyringName:       outcome.KeyringName,
			NativePyPIKeyring: outcome.NativePyPIKeyring,
		})
	}
	return nil
}

func signedInOrgDisplay(organization login.Organization) string {
	name := servertext.Line(organization.Name)
	if name != "" {
		return name
	}
	return servertext.Line(organization.Slug)
}

func envValue(env func(string) (string, bool), key string) string {
	if env == nil {
		return ""
	}
	value, _ := env(key)
	return value
}
