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
	"github.com/packagemaze/maze-cli/internal/output"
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
	var outputFile string
	command := &cobra.Command{
		Use:   "token",
		Short: "Print or write a saved profile's PackageMaze Token from the OS keyring",
		Long: "Read the PackageMaze Token for an Organization or saved profile from the OS keyring and print the raw Token Secret to stdout, or write it to a mode-0600 file with --output-file.\n\n" +
			"Use this inside a user-level credential helper, pipe it to commands that accept --token-stdin, or pass --output-file to tools such as Docker BuildKit --secret.",
		Example: "  maze auth token --org your-org\n" +
			"  maze auth token --org your-org --output-file /tmp/maze-token\n" +
			"  maze auth token --profile release",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			source, err := resolveSavedProfileToken(flags, deps)
			if err != nil {
				return err
			}
			if cmd.Flags().Changed("output-file") {
				return output.WriteTokenFile(outputFile, source.Token)
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), source.Token)
			return err
		},
	}
	bindProfileLookupFlags(command, &flags)
	command.Flags().StringVar(&outputFile, "output-file", "", "Write the raw Token Secret to this mode-0600 file instead of printing it to stdout")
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
	var all bool
	var allowInsecureLocalhost bool
	command := &cobra.Command{
		Use:   "logout",
		Short: "Revoke a saved login Token on PackageMaze and remove its profile",
		Long: "Revoke the saved PackageMaze Token on PackageMaze, then delete its profile from credentials.json and remove its Token (plus any unshared PyPI keyring entries) from the OS keyring.\n\n" +
			"When PackageMaze cannot be reached, does not support self-revocation, or reports the Token is already expired or revoked, the local profile and keyring entries are still removed and the command states whether revocation happened.",
		Example: "  maze auth logout\n" +
			"  maze auth logout --org your-org\n" +
			"  maze auth logout --profile release\n" +
			"  maze auth logout --all",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if all && (strings.TrimSpace(organization) != "" || strings.TrimSpace(profile) != "") {
				return errors.New("--all cannot be combined with --org or --profile")
			}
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
			targets, err := selectLogoutProfiles(profiles, organization, profile, all, path)
			if err != nil {
				return err
			}
			if len(targets) == 0 {
				_, err = fmt.Fprintln(cmd.ErrOrStderr(), "No saved PackageMaze profiles found.")
				return err
			}

			opts := login.LogoutOptions{
				AllowInsecureLocalhost: allowInsecureLocalhost,
				DefaultAPIURL:          strings.TrimRight(auth.DefaultBaseURL, "/") + "/v1",
				HTTPClient:             deps.HTTPClient,
				SecretStore:            deps.SecretStore,
				Now:                    deps.Now,
			}

			var cleanupErrs []error
			for _, target := range targets {
				result, logoutErr := login.LogoutProfile(cmd.Context(), path, target, opts)
				if logoutErr != nil {
					if result.RevokeState == login.RevokeStateRevoked {
						_, _ = fmt.Fprintf(
							cmd.ErrOrStderr(),
							"Note: revoked Token for profile %s (Organization %s) on PackageMaze, but removing local credentials failed.\n",
							servertext.Line(target),
							servertext.Line(result.Organization),
						)
					}
					if !all {
						return logoutErr
					}
					profileErr := fmt.Errorf("profile %s: %w", servertext.Line(target), logoutErr)
					_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Error: %s\n", servertext.Line(profileErr.Error()))
					cleanupErrs = append(cleanupErrs, profileErr)
					continue
				}
				if writeErr := writeLogoutResult(cmd, result); writeErr != nil {
					return writeErr
				}
			}
			return errors.Join(cleanupErrs...)
		},
	}
	command.Flags().StringVar(&organization, "org", "", "PackageMaze Organization slug")
	command.Flags().StringVar(&profile, "profile", "", "Saved profile name")
	command.Flags().BoolVar(&all, "all", false, "Revoke and remove every saved profile")
	command.Flags().BoolVar(&allowInsecureLocalhost, "allow-insecure-localhost", false, "Allow http saved API URLs only for localhost development")
	return command
}

func selectLogoutProfiles(profiles map[string]login.Profile, organization string, profileName string, all bool, path string) ([]string, error) {
	if all {
		names := make([]string, 0, len(profiles))
		for name := range profiles {
			names = append(names, name)
		}
		sort.Strings(names)
		return names, nil
	}
	target, err := selectLogoutProfile(profiles, organization, profileName, path)
	if err != nil {
		return nil, err
	}
	return []string{target}, nil
}

func writeLogoutResult(cmd *cobra.Command, result login.LogoutResult) error {
	name := servertext.Line(result.Profile)
	org := servertext.Line(result.Organization)
	detail := servertext.Line(result.RevokeDetail)
	expiresAt := servertext.Line(result.ExpiresAt)

	switch result.RevokeState {
	case login.RevokeStateRevoked:
		_, err := fmt.Fprintf(
			cmd.OutOrStdout(),
			"Removed profile %s (Organization %s) and revoked its Token on PackageMaze.\n",
			name,
			org,
		)
		return err

	case login.RevokeStateRejected:
		if result.LocallyExpired {
			if _, err := fmt.Fprintf(
				cmd.OutOrStdout(),
				"Removed profile %s (Organization %s); its Token had already expired.\n",
				name,
				org,
			); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(
				cmd.ErrOrStderr(),
				"Note: PackageMaze rejected the Token for profile %s (it expired at %s); local credentials were removed.\n",
				name,
				expiresAt,
			)
			return nil
		}
		if _, err := fmt.Fprintf(
			cmd.OutOrStdout(),
			"Removed profile %s (Organization %s) locally; PackageMaze rejected the Token (it may already be revoked, expired, or ineligible for self-revocation).\n",
			name,
			org,
		); err != nil {
			return err
		}
		if detail != "" {
			_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Note: PackageMaze answered for profile %s: %s\n", name, detail)
		}
		return nil

	case login.RevokeStateUnsupported:
		if _, err := fmt.Fprintf(
			cmd.OutOrStdout(),
			"Removed profile %s (Organization %s) locally; its Token was not revoked on PackageMaze.\n",
			name,
			org,
		); err != nil {
			return err
		}
		if result.LocallyExpired {
			_, _ = fmt.Fprintf(
				cmd.ErrOrStderr(),
				"Note: this PackageMaze server does not support Token self-revocation, and the Token in profile %s already expired at %s.\n",
				name,
				expiresAt,
			)
			return nil
		}
		_, _ = fmt.Fprintf(
			cmd.ErrOrStderr(),
			"Warning: this PackageMaze server does not support Token self-revocation yet; revoke the Token for profile %s in Organization settings if it is still active.\n",
			name,
		)
		return nil

	case login.RevokeStateNoSecret:
		if _, err := fmt.Fprintf(
			cmd.OutOrStdout(),
			"Removed profile %s (Organization %s) locally; its Token was not revoked on PackageMaze.\n",
			name,
			org,
		); err != nil {
			return err
		}
		if result.LocallyExpired {
			_, _ = fmt.Fprintf(
				cmd.ErrOrStderr(),
				"Note: no Token for profile %s was found in the OS keyring, and its Token already expired at %s.\n",
				name,
				expiresAt,
			)
			return nil
		}
		_, _ = fmt.Fprintf(
			cmd.ErrOrStderr(),
			"Warning: no Token for profile %s was found in the OS keyring, so it could not be revoked on PackageMaze; revoke it in Organization settings if it is still active.\n",
			name,
		)
		return nil

	case login.RevokeStateUnsafeURL:
		if _, err := fmt.Fprintf(
			cmd.OutOrStdout(),
			"Removed profile %s (Organization %s) locally; its Token was not revoked on PackageMaze.\n",
			name,
			org,
		); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(
			cmd.ErrOrStderr(),
			"Warning: skipped revoking Token for profile %s on PackageMaze because its saved API URL was refused (%s); revoke it in Organization settings if it is still active.\n",
			name,
			detail,
		)
		return nil

	default:
		if _, err := fmt.Fprintf(
			cmd.OutOrStdout(),
			"Removed profile %s (Organization %s) locally; its Token was not revoked on PackageMaze.\n",
			name,
			org,
		); err != nil {
			return err
		}
		if result.LocallyExpired {
			_, _ = fmt.Fprintf(
				cmd.ErrOrStderr(),
				"Note: could not revoke Token for profile %s on PackageMaze (%s), and its Token already expired at %s.\n",
				name,
				detail,
				expiresAt,
			)
			return nil
		}
		_, _ = fmt.Fprintf(
			cmd.ErrOrStderr(),
			"Warning: could not revoke Token for profile %s on PackageMaze (%s); revoke it in Organization settings if it is still active.\n",
			name,
			detail,
		)
		return nil
	}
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
