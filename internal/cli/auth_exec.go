package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/packagemaze/maze-cli/internal/auth"
	"github.com/packagemaze/maze-cli/internal/endpoint"
	"github.com/packagemaze/maze-cli/internal/output"
	"github.com/packagemaze/maze-cli/internal/subprocess"
)

const execTokenFileEnv = "MAZE_TOKEN_FILE"

// ExitError carries the exit status of the command maze auth exec ran. The
// command has already reported its own failure, so maze prints nothing more.
type ExitError struct {
	Code int
}

func (err *ExitError) Error() string {
	return fmt.Sprintf("the command exited with status %d", err.Code)
}

type execDependencies struct {
	Run       subprocess.Runner
	Signals   func() (<-chan os.Signal, func())
	Environ   func() []string
	MkdirTemp func(dir string, pattern string) (string, error)
	RemoveAll func(path string) error
}

func defaultExecDependencies() execDependencies {
	return execDependencies{
		Run:       subprocess.Run,
		Signals:   subprocess.NotifySignals,
		Environ:   os.Environ,
		MkdirTemp: os.MkdirTemp,
		RemoveAll: os.RemoveAll,
	}
}

// outputFlags print the Token, which maze auth exec gives only to the command.
var outputFlags = []string{"format", "output-name", "json", "allow-github-output-outside-actions"}

func newAuthExecCommand(deps auth.Dependencies, execDeps execDependencies) *cobra.Command {
	var config auth.Config
	var reportedRef, reportedCommit string
	var profileFlags profileLookupFlags
	var tokenFile bool
	command := &cobra.Command{
		Use:   "exec [flags] -- <command> [args...]",
		Short: "Run a command with MAZE_TOKEN injected into its environment",
		Long: "Acquire a PackageMaze Token — either by exchanging a workload identity token (--feed and --purpose) or by reading a saved local profile from the OS keyring (--org or --profile) — and run the command with MAZE_TOKEN set in its environment.\n\n" +
			"With --token-file, maze also writes the raw Token to a mode-0600 file inside a temporary mode-0700 directory, exports MAZE_TOKEN_FILE, and removes the directory when the command exits.\n\n" +
			"maze auth exec is protocol-agnostic: it does not generate package-client configuration files. The Token is never printed or passed as an argument, and maze exits with the command's exit status.",
		Example: "  maze auth exec --feed your-org/npm --purpose install -- npm ci\n" +
			"  maze auth exec --feed your-org/npm --purpose install --token-file -- docker build --secret id=maze_token,src=\"$MAZE_TOKEN_FILE\" .\n" +
			"  maze auth exec --org your-org -- npm ci\n" +
			"  your-platform-token-command | maze auth exec --identity-token-stdin --feed your-org/pypi --purpose install -- uv sync",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := refuseOutputFlags(cmd); err != nil {
				return err
			}
			if err := checkIdentityTokenAliases(cmd); err != nil {
				return err
			}
			if len(args) == 0 {
				return errors.New("maze auth exec needs a command to run after --")
			}
			if cmd.Flags().Changed("ref") {
				config.ReportedRef = &reportedRef
			}
			if cmd.Flags().Changed("commit") {
				config.ReportedCommit = &reportedCommit
			}
			profileFlags.AllowInsecureLocalhost = config.AllowInsecureLocalhost
			runDeps := deps
			if runDeps.Env == nil {
				runDeps.Env = auth.DefaultDependencies().Env
			}
			runDeps.Stdin = cmd.InOrStdin()
			runDeps.Stderr = cmd.ErrOrStderr()
			return runAuthExec(cmd, config, profileFlags, tokenFile, runDeps, execDeps, args)
		},
	}
	bindExchangeFlags(command, &config, &reportedRef, &reportedCommit)
	flags := command.Flags()
	flags.StringVar(&profileFlags.Organization, "org", "", "PackageMaze Organization slug for a saved local profile (alternative to --feed/--purpose OIDC exchange)")
	flags.StringVar(&profileFlags.Profile, "profile", "", "Saved local profile name (alternative to --feed/--purpose OIDC exchange)")
	flags.StringVar(&profileFlags.PackageClientURL, "package-client-url", "", endpoint.PackageClientURLFlagHelp)
	flags.BoolVar(&tokenFile, "token-file", false, "Also write the raw Token to a mode-0600 temporary file, export MAZE_TOKEN_FILE, and remove it on exit")
	flags.SetInterspersed(false)
	for _, name := range outputFlags {
		_ = flags.MarkHidden(name)
	}
	return command
}

func refuseOutputFlags(cmd *cobra.Command) error {
	for _, name := range outputFlags {
		if cmd.Flags().Changed(name) {
			return fmt.Errorf("--%s does not apply to maze auth exec: it gives the Token only to the command", name)
		}
	}
	return nil
}

func runAuthExec(
	cmd *cobra.Command,
	config auth.Config,
	profileFlags profileLookupFlags,
	writeTokenFile bool,
	deps auth.Dependencies,
	execDeps execDependencies,
	argv []string,
) error {
	useOIDC := len(config.Feeds) > 0 || strings.TrimSpace(config.Purpose) != "" ||
		config.OIDCTokenFile != "" || config.OIDCTokenStdin || config.IdentityInjected ||
		cmd.Flags().Changed("provider") || cmd.Flags().Changed("audience") ||
		cmd.Flags().Changed("base-url") || cmd.Flags().Changed("api-url")
	useProfile := strings.TrimSpace(profileFlags.Organization) != "" || strings.TrimSpace(profileFlags.Profile) != ""
	if useOIDC && useProfile {
		return errors.New("choose either OIDC exchange (--feed/--purpose) or a saved local profile (--org/--profile), not both")
	}

	var token string
	var clearEnv []string
	if useOIDC {
		result, resolved, err := auth.Exchange(cmd.Context(), config, deps)
		if err != nil {
			return err
		}
		token = result.Token
		clearEnv = consumedIdentityTokenEnvNames(resolved)
		if resolved.Verbose {
			_, _ = fmt.Fprint(cmd.ErrOrStderr(), providerDiagnostic(resolved, result.Provider))
		}
	} else {
		source, err := resolveSavedProfileToken(profileFlags, deps)
		if err != nil {
			return err
		}
		token = source.Token
	}

	signals, stopSignals := execDeps.Signals()
	defer stopSignals()

	setEnv := map[string]string{
		endpoint.DefaultTokenEnv: token,
	}
	if writeTokenFile {
		mkdirTemp := execDeps.MkdirTemp
		if mkdirTemp == nil {
			mkdirTemp = os.MkdirTemp
		}
		removeAll := execDeps.RemoveAll
		if removeAll == nil {
			removeAll = os.RemoveAll
		}
		dir, err := mkdirTemp("", "maze-exec-")
		if err != nil {
			return fmt.Errorf("create temporary token directory: %w", err)
		}
		defer func() {
			if rmErr := removeAll(dir); rmErr != nil {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "maze auth exec: could not remove %s: %v\n", dir, rmErr)
			}
		}()
		tokenPath := filepath.Join(dir, "token")
		if err := output.WriteTokenFile(tokenPath, token); err != nil {
			return fmt.Errorf("write temporary token file: %w", err)
		}
		setEnv[execTokenFileEnv] = tokenPath
	} else {
		clearEnv = append(clearEnv, execTokenFileEnv)
	}

	if config.Verbose {
		names := []string{endpoint.DefaultTokenEnv}
		if writeTokenFile {
			names = append(names, execTokenFileEnv)
		}
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "maze auth exec: set %s\n", strings.Join(names, ", "))
		if len(clearEnv) > 0 {
			_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "maze auth exec: cleared %s\n", strings.Join(clearEnv, ", "))
		}
	}

	code, err := execDeps.Run(subprocess.Spec{
		Path:   argv[0],
		Args:   argv[1:],
		Env:    applyExecEnv(execDeps.Environ(), setEnv, clearEnv),
		Stdin:  cmd.InOrStdin(),
		Stdout: cmd.OutOrStdout(),
		Stderr: cmd.ErrOrStderr(),
	}, signals)
	if err != nil {
		return err
	}
	if code != 0 {
		return &ExitError{Code: code}
	}
	return nil
}

func applyExecEnv(inherited []string, set map[string]string, clear []string) []string {
	owned := make(map[string]bool, len(set)+len(clear))
	for name := range set {
		owned[strings.ToUpper(name)] = true
	}
	for _, name := range clear {
		owned[strings.ToUpper(name)] = true
	}
	env := make([]string, 0, len(inherited)+len(set))
	for _, entry := range inherited {
		name, _, _ := strings.Cut(entry, "=")
		if !owned[strings.ToUpper(name)] {
			env = append(env, entry)
		}
	}
	env = append(env, endpoint.DefaultTokenEnv+"="+set[endpoint.DefaultTokenEnv])
	if path, ok := set[execTokenFileEnv]; ok {
		env = append(env, execTokenFileEnv+"="+path)
	}
	return env
}

func consumedIdentityTokenEnvNames(resolved auth.ResolvedConfig) []string {
	candidates := []string{
		resolved.OIDCTokenEnv,
		auth.DefaultOIDCTokenEnv,
		auth.IdentityTokenEnv,
		"PACKAGEMAZE_OIDC_TOKEN",
	}
	seen := map[string]bool{}
	names := make([]string, 0, len(candidates))
	for _, name := range candidates {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		key := strings.ToUpper(name)
		if seen[key] {
			continue
		}
		seen[key] = true
		names = append(names, name)
	}
	return names
}
