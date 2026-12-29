package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/packagemaze/maze-cli/internal/auth"
	"github.com/packagemaze/maze-cli/internal/dockerbundle"
	dockerbundlehex "github.com/packagemaze/maze-cli/internal/dockerbundle/hex"
	dockerbundlemaven "github.com/packagemaze/maze-cli/internal/dockerbundle/maven"
	dockerbundlenpm "github.com/packagemaze/maze-cli/internal/dockerbundle/npm"
	dockerbundlenuget "github.com/packagemaze/maze-cli/internal/dockerbundle/nuget"
	dockerbundlepypi "github.com/packagemaze/maze-cli/internal/dockerbundle/pypi"
	"github.com/packagemaze/maze-cli/internal/hexrepo"
)

// dockerBundleRenderers is the composition root's selection of Docker BuildKit
// secret bundle renderers for each supported Artifact Protocol.
func dockerBundleRenderers(hexPublicKey hexrepo.PublicKeySource) dockerbundle.Registry {
	return dockerbundle.Registry{
		"hex":   dockerbundlehex.Renderer(hexPublicKey),
		"maven": dockerbundlemaven.Render,
		"npm":   dockerbundlenpm.Render,
		"nuget": dockerbundlenuget.Render,
		"pypi":  dockerbundlepypi.Render,
	}
}

type dockerBundleDependencies struct {
	Filesystem dockerbundle.Filesystem
}

func defaultDockerBundleDependencies() dockerBundleDependencies {
	return dockerBundleDependencies{
		Filesystem: dockerbundle.OSFilesystem(),
	}
}

func newAuthDockerBundleCommand(deps auth.Dependencies, bundleDeps dockerBundleDependencies) *cobra.Command {
	var config auth.Config
	var reportedRef, reportedCommit string
	var secretID, outputDir, bundleFormat string
	var jsonAlias bool

	command := &cobra.Command{
		Use:   "docker-bundle",
		Short: "Create a private Docker BuildKit secret bundle for a PackageMaze Feed",
		Long: "Exchange the job's workload identity token for a short-lived PackageMaze Token with purpose docker-build, " +
			"then write a mode-0600 POSIX shell secret bundle for the granted Feed's Artifact Protocol.\n\n" +
			"Pass the returned secret_args to docker buildx build, or secret_files to docker/build-push-action, and source " +
			"/run/secrets/<secret_id> inside Dockerfile RUN instructions. The Token Secret is written only to the mode-0600 " +
			"bundle file and is never printed to stdout or stderr.",
		Example: "  maze auth docker-bundle --feed your-org/npm\n" +
			"  maze auth docker-bundle --feed your-org/pypi --secret-id packagemaze_pypi_app --format shell\n" +
			"  maze auth docker-bundle --feed your-org/hex\n" +
			"  maze auth docker-bundle --feed your-org/nuget\n" +
			"  maze auth docker-bundle --feed your-org/maven\n" +
			"  your-platform-token-command | maze auth docker-bundle --identity-token-stdin --feed your-org/npm",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := checkIdentityTokenAliases(cmd); err != nil {
				return err
			}
			formatValue, err := parseDockerBundleFormat(bundleFormat, jsonAlias)
			if err != nil {
				return err
			}
			if len(config.Feeds) != 1 {
				return errors.New("maze auth docker-bundle requires exactly one --feed")
			}
			if cmd.Flags().Changed("ref") {
				config.ReportedRef = &reportedRef
			}
			if cmd.Flags().Changed("commit") {
				config.ReportedCommit = &reportedCommit
			}
			runDeps := deps
			if runDeps.Env == nil {
				runDeps.Env = auth.DefaultDependencies().Env
			}
			runDeps.Stdin = cmd.InOrStdin()
			runDeps.Stderr = cmd.ErrOrStderr()
			return runAuthDockerBundle(cmd, config, runDeps, bundleDeps, secretID, outputDir, formatValue)
		},
	}

	flags := command.Flags()
	flags.StringVar(&config.BaseURL, "base-url", "", "PackageMaze API Domain base URL (default: MAZE_BASE_URL, else https://api.packagemaze.com)")
	flags.StringVar(&config.APIURL, "api-url", "", "Full PackageMaze API root URL override (default: {base-url}/v1)")
	flags.StringArrayVar(&config.Feeds, "feed", nil, "PackageMaze Feed in `org/feed` form")
	flags.StringVar(&config.Purpose, "purpose", "docker-build", "Token request purpose (default: docker-build)")
	flags.StringVar(&config.Provider, "provider", "auto", providerFlagHelp)
	flags.StringVar(&config.Audience, "audience", "", "OIDC audience to request or expect (default: {base-url})")
	bindIdentityTokenFlags(command, &config.OIDCTokenEnv, &config.OIDCTokenFile, &config.OIDCTokenStdin)
	flags.BoolVar(&config.IdentityInjected, "identity-token-injected", false, "The platform adds this job's identity token to the exchange request as an Authorization Bearer header, so maze sends none and names no provider")
	flags.StringVar(&config.SetupInvocationID, "setup-invocation-id", "", "Unverified non-secret wrapper invocation id (default: MAZE_SETUP_INVOCATION_ID)")
	flags.StringVar(&reportedRef, "ref", "", reportedFlagHelp("git ref"))
	flags.StringVar(&reportedCommit, "commit", "", reportedFlagHelp("git commit"))
	flags.StringVar(&config.ClientContextJSON, "client-context-json", "", "Legacy caller-supplied, unverified client metadata JSON accepted for compatibility")
	flags.StringVar(&secretID, "secret-id", "", "Docker BuildKit secret ID (default: packagemaze_<artifact_protocol>)")
	flags.StringVar(&outputDir, "output-dir", "", "Directory where the mode-0600 secret bundle file is created (default: RUNNER_TEMP, else system temp directory)")
	flags.StringVar(&bundleFormat, "format", "json", "Output format: json or shell")
	flags.BoolVar(&jsonAlias, "json", false, "Alias for --format json")
	flags.DurationVar(&config.Timeout, "timeout", 15*time.Second, "HTTP timeout")
	flags.BoolVar(&config.Verbose, "verbose", false, "Print non-secret diagnostics to stderr")
	flags.BoolVar(&config.AllowInsecureLocalhost, "allow-insecure-localhost", false, "Allow http URLs only for localhost development")
	_ = command.MarkFlagRequired("feed")
	return command
}

func parseDockerBundleFormat(format string, jsonAlias bool) (string, error) {
	normalized := strings.ToLower(strings.TrimSpace(format))
	if jsonAlias {
		if normalized != "" && normalized != "json" {
			return "", errors.New("--json cannot be combined with --format")
		}
		return "json", nil
	}
	switch normalized {
	case "", "json":
		return "json", nil
	case "shell":
		return "shell", nil
	default:
		return "", errors.New("format must be json or shell")
	}
}

func runAuthDockerBundle(
	cmd *cobra.Command,
	config auth.Config,
	deps auth.Dependencies,
	bundleDeps dockerBundleDependencies,
	secretID string,
	outputDir string,
	format string,
) error {
	result, resolved, err := auth.Exchange(cmd.Context(), config, deps)
	if err != nil {
		return err
	}
	feeds, err := grantedFeeds(result, resolved.AllowInsecureLocalhost)
	if err != nil {
		return err
	}
	if len(feeds) != 1 {
		return fmt.Errorf("expected a single granted Feed for Docker secret bundle, got %d", len(feeds))
	}
	targetDir := strings.TrimSpace(outputDir)
	if targetDir == "" && deps.Env != nil {
		if runnerTemp, ok := deps.Env("RUNNER_TEMP"); ok && strings.TrimSpace(runnerTemp) != "" {
			targetDir = strings.TrimSpace(runnerTemp)
		}
	}
	bundle, err := dockerbundle.Create(targetDir, dockerbundle.Request{
		Feed: dockerbundle.Feed{
			Reference: feeds[0].Reference,
			BaseURL:   feeds[0].BaseURL,
			Protocol:  feeds[0].ArtifactProtocol,
		},
		Token:    result.Token,
		SecretID: secretID,
	}, dockerBundleRenderers(feedPublicKey(cmd.Context(), deps, resolved)), bundleDeps.Filesystem)
	if err != nil {
		return err
	}
	bundle.ExpiresAt = result.ExpiresAt
	bundle.BuildNumber = result.BuildNumber
	bundle.BuildURL = result.BuildURL
	if resolved.Verbose {
		_, _ = fmt.Fprint(cmd.ErrOrStderr(), providerDiagnostic(resolved, result.Provider))
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "maze auth docker-bundle: %s Feed %s -> secret %s at %s\n", bundle.ArtifactProtocol, bundle.Feed, bundle.SecretID, bundle.SecretPath)
	}
	return writeDockerBundle(cmd.OutOrStdout(), bundle, format)
}

func writeDockerBundle(writer io.Writer, bundle dockerbundle.Bundle, format string) error {
	if format == "shell" {
		return writeDockerBundleShell(writer, bundle)
	}
	return writeDockerBundleJSON(writer, bundle)
}

func writeDockerBundleJSON(writer io.Writer, bundle dockerbundle.Bundle) error {
	payload := struct {
		SecretID         string `json:"secret_id"`
		SecretPath       string `json:"secret_path"`
		SecretArgs       string `json:"secret_args"`
		SecretFiles      string `json:"secret_files"`
		Feed             string `json:"feed"`
		FeedBaseURL      string `json:"feed_base_url"`
		ArtifactProtocol string `json:"artifact_protocol"`
		ExpiresAt        string `json:"expires_at"`
		BuildNumber      int64  `json:"build_number,omitempty"`
		BuildURL         string `json:"build_url,omitempty"`
	}{
		SecretID:         bundle.SecretID,
		SecretPath:       bundle.SecretPath,
		SecretArgs:       bundle.SecretArgs,
		SecretFiles:      bundle.SecretFiles,
		Feed:             bundle.Feed,
		FeedBaseURL:      bundle.FeedBaseURL,
		ArtifactProtocol: bundle.ArtifactProtocol,
		ExpiresAt:        bundle.ExpiresAt.UTC().Format(time.RFC3339),
		BuildNumber:      bundle.BuildNumber,
		BuildURL:         bundle.BuildURL,
	}
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(payload); err != nil {
		return err
	}
	_, err := io.WriteString(writer, buffer.String())
	return err
}

func writeDockerBundleShell(writer io.Writer, bundle dockerbundle.Bundle) error {
	type entry struct {
		name  string
		value string
	}
	entries := []entry{
		{name: "MAZE_DOCKER_SECRET_ID", value: bundle.SecretID},
		{name: "MAZE_DOCKER_SECRET_PATH", value: bundle.SecretPath},
		{name: "MAZE_DOCKER_SECRET_ARGS", value: bundle.SecretArgs},
		{name: "MAZE_DOCKER_SECRET_FILES", value: bundle.SecretFiles},
		{name: "MAZE_FEED", value: bundle.Feed},
		{name: "MAZE_FEED_BASE_URL", value: bundle.FeedBaseURL},
		{name: "MAZE_ARTIFACT_PROTOCOL", value: bundle.ArtifactProtocol},
		{name: "MAZE_TOKEN_EXPIRES_AT", value: bundle.ExpiresAt.UTC().Format(time.RFC3339)},
	}
	if bundle.BuildNumber != 0 {
		entries = append(entries, entry{name: "MAZE_BUILD_NUMBER", value: fmt.Sprintf("%d", bundle.BuildNumber)})
	}
	if bundle.BuildURL != "" {
		entries = append(entries, entry{name: "MAZE_BUILD_URL", value: bundle.BuildURL})
	}
	for _, item := range entries {
		if _, err := fmt.Fprintf(writer, "export %s=%s\n", item.name, dockerbundle.ShellQuote(item.value)); err != nil {
			return err
		}
	}
	return nil
}
