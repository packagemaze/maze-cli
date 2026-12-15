package cli

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/packagemaze/maze-cli/internal/auth"
	"github.com/packagemaze/maze-cli/internal/endpoint"
	"github.com/packagemaze/maze-cli/internal/login"
	"github.com/packagemaze/maze-cli/internal/servertext"
	"github.com/packagemaze/maze-cli/internal/tokensource"
)

type profileLookupFlags struct {
	Organization           string
	Profile                string
	PackageClientURL       string
	AllowInsecureLocalhost bool
}

func newAuthTokenCommand(deps auth.Dependencies) *cobra.Command {
	var flags profileLookupFlags
	command := &cobra.Command{
		Use:   "token",
		Short: "Print a saved profile's PackageMaze Token from the OS keyring",
		Long: "Read the PackageMaze Token for an Organization or saved profile from the OS keyring and print only the raw Token Secret to stdout.\n\n" +
			"Use this inside a user-level credential helper (such as a pnpm tokenHelper wrapper script) or pipe it to commands that accept --token-stdin.",
		Example: "  maze auth token --org your-org\n" +
			"  maze auth token --profile release",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			source, err := resolveSavedProfileToken(flags, deps)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), source.Token)
			return err
		},
	}
	bindProfileLookupFlags(command, &flags)
	return command
}

func newAuthEnvCommand(deps auth.Dependencies) *cobra.Command {
	var flags profileLookupFlags
	var shell string
	command := &cobra.Command{
		Use:   "env",
		Short: "Print shell commands to export MAZE_TOKEN from the OS keyring",
		Long: "Read the PackageMaze Token for an Organization or saved profile from the OS keyring and print a shell command that exports MAZE_TOKEN for the current shell.\n\n" +
			"Evaluate the output so package clients such as npm, Yarn, and pnpm can read ${MAZE_TOKEN} without storing any Token Secret in plaintext on disk.",
		Example: "  eval \"$(maze auth env --org your-org)\"\n" +
			"  maze auth env --org your-org --shell fish | source\n" +
			"  maze auth env --org your-org --shell powershell | Invoke-Expression",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			source, err := resolveSavedProfileToken(flags, deps)
			if err != nil {
				return err
			}
			line, err := formatTokenEnvExport(shell, source.Token)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), line)
			return err
		},
	}
	bindProfileLookupFlags(command, &flags)
	command.Flags().StringVar(&shell, "shell", "sh", "Target shell syntax: sh, bash, zsh, fish, or powershell")
	return command
}

func newAuthLogoutCommand(deps auth.Dependencies) *cobra.Command {
	var organization string
	var profile string
	command := &cobra.Command{
		Use:   "logout",
		Short: "Remove a saved profile and delete its Token from the OS keyring",
		Long: "Delete a saved profile from credentials.json and remove its PackageMaze Token (plus any unshared PyPI keyring entries) from the OS keyring.\n\n" +
			"This removes local credentials only; to revoke the Token on PackageMaze, revoke it in Organization settings.",
		Example: "  maze auth logout --org your-org\n" +
			"  maze auth logout --profile release",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if deps.ConfigDir == nil {
				return errors.New("no user config directory is configured")
			}
			dir, err := deps.ConfigDir()
			if err != nil {
				return fmt.Errorf("find the user config directory: %w", err)
			}
			path := login.CredentialsPath(dir)
			profiles, err := login.LoadProfiles(path)
			if err != nil {
				return err
			}
			target, err := selectLogoutProfile(profiles, organization, profile, path)
			if err != nil {
				return err
			}
			removed, err := login.DeleteProfileWithSecret(path, target, deps.SecretStore)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(
				cmd.OutOrStdout(),
				"Removed profile %s (Organization %s) and deleted its Token from the OS keyring.\n",
				servertext.Line(target),
				servertext.Line(removed.Organization),
			)
			return err
		},
	}
	command.Flags().StringVar(&organization, "org", "", "PackageMaze Organization slug")
	command.Flags().StringVar(&profile, "profile", "", "Saved profile name")
	return command
}

func bindProfileLookupFlags(command *cobra.Command, flags *profileLookupFlags) {
	f := command.Flags()
	f.StringVar(&flags.Organization, "org", "", "PackageMaze Organization slug")
	f.StringVar(&flags.Profile, "profile", "", "Saved profile name")
	f.StringVar(&flags.PackageClientURL, "package-client-url", "", endpoint.PackageClientURLFlagHelp)
	f.BoolVar(&flags.AllowInsecureLocalhost, "allow-insecure-localhost", false, "Allow http URLs only for localhost development")
}

func resolveSavedProfileToken(flags profileLookupFlags, deps auth.Dependencies) (tokensource.Source, error) {
	env := deps.Env
	if env == nil {
		env = auth.DefaultDependencies().Env
	}
	packageClientURL := endpoint.ResolvePackageClientURL(flags.PackageClientURL, env)
	if err := endpoint.ValidateURL("package-client-url", packageClientURL, flags.AllowInsecureLocalhost); err != nil {
		return tokensource.Source{}, err
	}
	if deps.ConfigDir == nil {
		return tokensource.Source{}, errors.New("no user config directory is configured")
	}
	organization, err := resolveProfileOrganization(flags.Organization, flags.Profile, deps.ConfigDir)
	if err != nil {
		return tokensource.Source{}, err
	}
	now := deps.Now
	if now == nil {
		now = time.Now
	}
	source, err := tokensource.Resolve(tokensource.Lookup{
		ConfigDir:        deps.ConfigDir,
		Env:              env,
		MigrateLegacy:    true,
		Now:              now,
		PackageClientURL: packageClientURL,
		Profile:          flags.Profile,
		SecretStore:      deps.SecretStore,
		// Leave TokenEnv empty so maze auth token/env always read the OS keyring
		// profile rather than re-emitting an already-exported MAZE_TOKEN.
		TokenEnv: "",
	}, organization)
	if errors.Is(err, tokensource.ErrNotFound) {
		return tokensource.Source{}, fmt.Errorf("no saved profile found for Organization %s; run maze auth login --org %s", servertext.Line(organization), servertext.Line(organization))
	}
	if err != nil {
		return tokensource.Source{}, err
	}
	if len(source.Problems) > 0 {
		return tokensource.Source{}, fmt.Errorf("saved profile cannot be used: %w", source.Problems[0])
	}
	if strings.ContainsAny(source.Token, "\r\n\x00") {
		return tokensource.Source{}, errors.New("saved Token contains unsupported control characters")
	}
	return source, nil
}

func resolveProfileOrganization(organization string, profileName string, configDir func() (string, error)) (string, error) {
	org := strings.TrimSpace(organization)
	if org != "" {
		if !endpoint.ValidFeedSegment(org) {
			return "", errors.New("--org must be an Organization slug")
		}
		return org, nil
	}
	dir, err := configDir()
	if err != nil {
		return "", fmt.Errorf("find the user config directory for saved profiles: %w", err)
	}
	path := login.CredentialsPath(dir)
	profiles, err := login.LoadProfiles(path)
	if err != nil {
		return "", err
	}
	requested := strings.TrimSpace(profileName)
	if requested != "" {
		saved, ok := profiles[requested]
		if !ok {
			return "", fmt.Errorf("profile %s is not in %s; run maze auth login --profile %s", servertext.Line(requested), path, servertext.Line(requested))
		}
		if !endpoint.ValidFeedSegment(saved.Organization) {
			return "", fmt.Errorf("profile %s in %s has an invalid Organization", servertext.Line(requested), path)
		}
		return saved.Organization, nil
	}
	switch len(profiles) {
	case 0:
		return "", errors.New("no saved PackageMaze profiles found; run maze auth login --org <organization>")
	case 1:
		for name, saved := range profiles {
			if !endpoint.ValidFeedSegment(saved.Organization) {
				return "", fmt.Errorf("profile %s in %s has an invalid Organization", servertext.Line(name), path)
			}
			return saved.Organization, nil
		}
	}
	names := make([]string, 0, len(profiles))
	for name := range profiles {
		names = append(names, name)
	}
	sort.Strings(names)
	return "", fmt.Errorf("several saved profiles (%s) exist; pass --org or --profile", strings.Join(names, ", "))
}

func selectLogoutProfile(profiles map[string]login.Profile, organization string, profileName string, path string) (string, error) {
	requested := strings.TrimSpace(profileName)
	org := strings.TrimSpace(organization)
	if org != "" && !endpoint.ValidFeedSegment(org) {
		return "", errors.New("--org must be an Organization slug")
	}
	if requested != "" {
		saved, ok := profiles[requested]
		if !ok {
			return "", fmt.Errorf("profile %s is not in %s", servertext.Line(requested), path)
		}
		if org != "" && !strings.EqualFold(saved.Organization, org) {
			return "", fmt.Errorf("profile %s holds a Token for Organization %s, not %s", servertext.Line(requested), servertext.Line(saved.Organization), servertext.Line(org))
		}
		return requested, nil
	}
	if org != "" {
		var matches []string
		for name, saved := range profiles {
			if strings.EqualFold(saved.Organization, org) {
				matches = append(matches, name)
			}
		}
		switch len(matches) {
		case 0:
			return "", fmt.Errorf("no saved profile for Organization %s in %s", servertext.Line(org), path)
		case 1:
			return matches[0], nil
		default:
			sort.Strings(matches)
			return "", fmt.Errorf("several saved profiles (%s) hold a Token for Organization %s; pass --profile", strings.Join(matches, ", "), servertext.Line(org))
		}
	}
	switch len(profiles) {
	case 0:
		return "", errors.New("no saved PackageMaze profiles found")
	case 1:
		for name := range profiles {
			return name, nil
		}
	}
	names := make([]string, 0, len(profiles))
	for name := range profiles {
		names = append(names, name)
	}
	sort.Strings(names)
	return "", fmt.Errorf("several saved profiles (%s) exist; pass --org or --profile", strings.Join(names, ", "))
}

func formatTokenEnvExport(shell string, token string) (string, error) {
	if strings.ContainsAny(token, "\r\n\x00") {
		return "", errors.New("Token contains unsupported control characters")
	}
	switch strings.ToLower(strings.TrimSpace(shell)) {
	case "", "sh", "bash", "zsh":
		escaped := strings.ReplaceAll(token, "'", `'\''`)
		return "export " + endpoint.DefaultTokenEnv + "='" + escaped + "'", nil
	case "fish":
		escaped := strings.ReplaceAll(token, `\`, `\\`)
		escaped = strings.ReplaceAll(escaped, "'", `\'`)
		return "set -gx " + endpoint.DefaultTokenEnv + " '" + escaped + "'", nil
	case "powershell", "pwsh":
		escaped := strings.ReplaceAll(token, "'", "''")
		return "$env:" + endpoint.DefaultTokenEnv + " = '" + escaped + "'", nil
	default:
		return "", fmt.Errorf("unsupported --shell %q; use sh, bash, zsh, fish, or powershell", shell)
	}
}
