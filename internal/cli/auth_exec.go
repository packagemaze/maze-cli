package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/packagemaze/maze-cli/internal/auth"
	"github.com/packagemaze/maze-cli/internal/clientconfig"
	"github.com/packagemaze/maze-cli/internal/clientconfig/hex"
	"github.com/packagemaze/maze-cli/internal/clientconfig/maven"
	"github.com/packagemaze/maze-cli/internal/clientconfig/npm"
	"github.com/packagemaze/maze-cli/internal/clientconfig/nuget"
	"github.com/packagemaze/maze-cli/internal/clientconfig/pypi"
	"github.com/packagemaze/maze-cli/internal/hexrepo"
	"github.com/packagemaze/maze-cli/internal/output"
	"github.com/packagemaze/maze-cli/internal/subprocess"
)

// packageClientContributors is the composition root's choice of package-client
// configuration for each supported Artifact Protocol.
func packageClientContributors(hexPublicKey hexrepo.PublicKeySource, hexCache *hexrepo.Cache, invocation maven.Invocation) clientconfig.Registry {
	return clientconfig.Registry{
		"hex":   hex.Contributor(hexPublicKey, hexCache),
		"maven": maven.Contributor(invocation),
		"npm":   npm.Contribute,
		"nuget": nuget.Contribute,
		"pypi":  pypi.Contribute,
	}
}

// feedPublicKey reads a Feed's public key with the HTTP client and time limit
// the Token exchange used. A publish Token may not read the key, and has no use
// for it: publish is the one purpose whose Token cannot install.
func feedPublicKey(ctx context.Context, deps auth.Dependencies, resolved auth.ResolvedConfig) hexrepo.PublicKeySource {
	if resolved.Purpose == "publish" {
		return hexrepo.NoPublicKey
	}
	client := deps.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: resolved.Timeout}
	}
	return hexrepo.FetchPublicKey(ctx, client)
}

// ExitError carries the exit status of the command maze auth exec ran. The
// command has already reported its own failure, so maze prints nothing more.
type ExitError struct {
	Code int
}

func (err *ExitError) Error() string {
	return fmt.Sprintf("the command exited with status %d", err.Code)
}

type execDependencies struct {
	Filesystem clientconfig.Filesystem
	Run        subprocess.Runner
	Signals    func() (<-chan os.Signal, func())
	Environ    func() []string
	// MavenVersion reads the version of an installed Maven; it may be nil.
	MavenVersion func(command string) string
	// FileExists looks in the working directory; it may be nil.
	FileExists func(name string) bool
	// CacheDir returns the user cache directory; defaults to os.UserCacheDir.
	CacheDir func() (string, error)
}

func defaultExecDependencies() execDependencies {
	return execDependencies{
		Filesystem:   clientconfig.OSFilesystem(),
		Run:          subprocess.Run,
		Signals:      subprocess.NotifySignals,
		Environ:      os.Environ,
		MavenVersion: maven.InstalledVersion,
		FileExists:   fileExists,
		CacheDir:     os.UserCacheDir,
	}
}

func fileExists(name string) bool {
	_, err := os.Stat(name)
	return err == nil
}

// outputFlags print the Token, which maze auth exec gives only to the command.
var outputFlags = []string{"format", "output-name", "json", "allow-github-output-outside-actions"}

func newAuthExecCommand(deps auth.Dependencies, execDeps execDependencies) *cobra.Command {
	var config auth.Config
	var reportedRef, reportedCommit string
	command := &cobra.Command{
		Use:   "exec [flags] -- <command> [args...]",
		Short: "Run a command with package clients signed in to PackageMaze Feeds",
		Long: "Exchange the job's identity token for a PackageMaze Token exactly as exchange-oidc does, then run the command with temporary package-client configuration for each Feed the Token was granted for, and remove it when the command ends.\n\n" +
			"npm Feeds: a private npm user config (NPM_CONFIG_USERCONFIG, read by npm and pnpm) with the first Feed as the registry and a Feed-URL-scoped credential for each, plus Corepack's registry and token variables for the first Feed (Yarn Berry reads MAZE_TOKEN from the project's .yarnrc.yml). " +
			"PyPI Feeds: PIP_INDEX_URL and UV_DEFAULT_INDEX for the first Feed, PIP_EXTRA_INDEX_URL and UV_INDEX for the others. " +
			"One Hex Feed: private Hex and Rebar3 configuration with a persistent per-Feed package cache (HEX_HOME, REBAR_CACHE_DIR), an ephemeral Rebar3 config directory (REBAR_GLOBAL_CONFIG_DIR), a cached Feed public key (refreshed every 24 hours or if the Feed key changes), and the Feed in place of hexpm. " +
			"NuGet Feeds: a private NuGet.Config with the Feeds as the only package sources, which every MSBuild restore reads through RestoreConfigFile, plus NuGetPackageSourceCredentials_packagemaze; an inherited NUGET_API_KEY is removed. " +
			"One Maven Feed: private Maven settings, named in MAVEN_ARGS, with the Feed as the mirror of every repository (Maven 3.9 or later), COURSIER_REPOSITORIES, COURSIER_CREDENTIALS and COURSIER_MIRRORS for Coursier, SBT_OPTS and SBT_CREDENTIALS for sbt, and an init script that maze adds to a gradle or gradlew command and names in MAZE_GRADLE_INIT_SCRIPT. The Token is in MAZE_TOKEN.\n\n" +
			"The Token is never printed or passed as an argument. No file holds it except the private credentials files for Coursier and sbt, for a Maven Feed. maze exits with the command's exit status.",
		Example: "  maze auth exec --feed your-org/npm --purpose install -- npm ci\n" +
			"  maze auth exec --feed your-org/npm --feed your-org/pypi --purpose install -- make install\n" +
			"  maze auth exec --feed your-org/hex --purpose install -- mix deps.get\n" +
			"  maze auth exec --feed your-org/nuget --purpose install -- dotnet restore\n" +
			"  maze auth exec --feed your-org/maven --purpose install -- mvn verify\n" +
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
			runDeps := deps
			if runDeps.Env == nil {
				runDeps.Env = auth.DefaultDependencies().Env
			}
			runDeps.Stdin = cmd.InOrStdin()
			runDeps.Stderr = cmd.ErrOrStderr()
			return runAuthExec(cmd, config, runDeps, execDeps, args)
		},
	}
	bindExchangeFlags(command, &config, &reportedRef, &reportedCommit)
	command.Flags().SetInterspersed(false)
	for _, name := range outputFlags {
		_ = command.Flags().MarkHidden(name)
	}
	return command
}

func refuseOutputFlags(cmd *cobra.Command) error {
	for _, name := range outputFlags {
		if cmd.Flags().Changed(name) {
			return fmt.Errorf("--%s does not apply to maze auth exec: it gives the Token only to the command's package clients", name)
		}
	}
	return nil
}

func runAuthExec(cmd *cobra.Command, config auth.Config, deps auth.Dependencies, execDeps execDependencies, argv []string) error {
	result, resolved, err := auth.Exchange(cmd.Context(), config, deps)
	if err != nil {
		return err
	}
	feeds, err := grantedFeeds(result, resolved.AllowInsecureLocalhost)
	if err != nil {
		return err
	}
	signals, stopSignals := execDeps.Signals()
	defer stopSignals()

	hexCache := &hexrepo.Cache{BaseDir: execDeps.CacheDir, Now: deps.Now}
	fetchHexKey := func(reference string, feedURL *url.URL, token string) (string, error) {
		fetching, fetched := untilSignal(cmd.Context(), signals)
		key, err := feedPublicKey(fetching, deps, resolved)(reference, feedURL, token)
		return key, errors.Join(fetched(), err)
	}
	var (
		cachedHexFeed clientconfig.Feed
		cachedHexKey  string
		hexFromCache  bool
	)
	hexPublicKey := fetchHexKey
	if resolved.Purpose != "publish" {
		hexPublicKey = hexCache.CachedPublicKey(fetchHexKey, func(feedURL *url.URL, key string, fromCache bool) {
			if !fromCache {
				return
			}
			for _, feed := range feeds {
				if feed.ArtifactProtocol == "hex" && feed.BaseURL.String() == feedURL.String() {
					cachedHexFeed = feed
					cachedHexKey = key
					hexFromCache = true
					break
				}
			}
		})
	}

	inherited := execDeps.Environ()
	mavenInvocation := maven.Invocation{
		Command:      argv,
		Purpose:      resolved.Purpose,
		LookupEnv:    func(name string) (string, bool) { return lookupEntry(inherited, name) },
		MavenVersion: execDeps.MavenVersion,
		FileExists:   execDeps.FileExists,
	}
	var sigSniffer *hexSignatureSniffer
	wrapStderr := func(dst io.Writer) io.Writer {
		if !hexFromCache {
			return dst
		}
		sigSniffer = &hexSignatureSniffer{dst: dst}
		return sigSniffer
	}
	code, err := configureAndRun(cmd, result, resolved, feeds, inherited, execDeps, hexPublicKey, hexCache, mavenInvocation, argv, signals, wrapStderr, true)
	if err != nil {
		return err
	}
	signatureError := sigSniffer != nil && sigSniffer.Matched()
	if code == 0 && !signatureError {
		return nil
	}
	// If the command failed (or Hex fell back to a stale cache after a
	// signature failure) while using a cached Hex public key (for example after
	// a Feed was recreated with a new RSA key within the 24h TTL), fetch the
	// live public key once. Retry the command only if the key changed.
	if hexFromCache && !isSignaledExit(code) {
		freshKey, fetchErr := fetchHexKey(cachedHexFeed.Reference, cachedHexFeed.BaseURL, result.Token)
		if fetchErr == nil && freshKey != "" && freshKey != cachedHexKey {
			_ = hexCache.WritePublicKey(cachedHexFeed.BaseURL, freshKey)
			hexCache.InvalidateRegistryCache(cachedHexFeed.BaseURL)
			_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "maze auth exec: public key for Feed %s changed; refreshed cache and retrying command\n", cachedHexFeed.Reference)
			fixedKey := func(string, *url.URL, string) (string, error) { return freshKey, nil }
			retryCode, retryErr := configureAndRun(cmd, result, resolved, feeds, inherited, execDeps, fixedKey, hexCache, mavenInvocation, argv, signals, nil, false)
			if retryErr != nil {
				return retryErr
			}
			if retryCode != 0 {
				return &ExitError{Code: retryCode}
			}
			return nil
		}
	}
	if code != 0 {
		return &ExitError{Code: code}
	}
	return nil
}

func configureAndRun(
	cmd *cobra.Command,
	result output.Result,
	resolved auth.ResolvedConfig,
	feeds []clientconfig.Feed,
	inherited []string,
	execDeps execDependencies,
	hexPublicKey hexrepo.PublicKeySource,
	hexCache *hexrepo.Cache,
	mavenInvocation maven.Invocation,
	argv []string,
	signals <-chan os.Signal,
	wrapStderr func(io.Writer) io.Writer,
	emitDiagnostics bool,
) (int, error) {
	workspace, err := clientconfig.NewWorkspace(execDeps.Filesystem)
	if err != nil {
		return 0, fmt.Errorf("create private package-client configuration: %w", err)
	}
	defer removeWorkspace(workspace, cmd.ErrOrStderr())
	contributors := packageClientContributors(hexPublicKey, hexCache, mavenInvocation)
	contribution, err := clientconfig.Configure(feeds, result.Token, contributors, workspace)
	if err != nil {
		return 0, err
	}
	childContribution := contribution
	childContribution.Clear = append(append([]string(nil), contribution.Clear...), consumedIdentityTokenEnvNames(resolved)...)
	if emitDiagnostics {
		if resolved.Verbose {
			describeExec(cmd.ErrOrStderr(), providerDiagnostic(resolved, result.Provider), feeds, childContribution)
		}
		for _, notice := range contribution.Notices {
			_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "maze auth exec: %s\n", notice)
		}
	}
	stderr := cmd.ErrOrStderr()
	if wrapStderr != nil {
		stderr = wrapStderr(stderr)
	}
	return execDeps.Run(subprocess.Spec{
		Path:   argv[0],
		Args:   append(slices.Clone(contribution.Arguments), argv[1:]...),
		Env:    clientconfig.Environ(inherited, childContribution),
		Stdin:  cmd.InOrStdin(),
		Stdout: cmd.OutOrStdout(),
		Stderr: stderr,
	}, signals)
}

func isSignaledExit(code int) bool {
	return code == 128+int(syscall.SIGINT) || code == 128+int(syscall.SIGTERM) || code == 128+int(syscall.SIGHUP)
}

const signatureSniffWindow = 512

var hexSignatureErrorMarkers = []string{
	"signature verification failed",
	"untrusted_signature",
	"bad_signature",
}

// hexSignatureSniffer streams stderr through to dst while scanning a bounded
// window for Hex/Rebar3 registry signature-verification failures.
type hexSignatureSniffer struct {
	mu      sync.Mutex
	dst     io.Writer
	tail    string
	matched bool
}

func (s *hexSignatureSniffer) Write(p []byte) (int, error) {
	n, err := s.dst.Write(p)
	s.mu.Lock()
	if !s.matched && n > 0 {
		combined := s.tail + strings.ToLower(string(p[:n]))
		for _, marker := range hexSignatureErrorMarkers {
			if strings.Contains(combined, marker) {
				s.matched = true
				s.tail = ""
				break
			}
		}
		if !s.matched {
			if len(combined) > signatureSniffWindow {
				combined = combined[len(combined)-signatureSniffWindow:]
			}
			s.tail = combined
		}
	}
	s.mu.Unlock()
	return n, err
}

func (s *hexSignatureSniffer) Matched() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.matched
}

// lookupEntry reads a variable from NAME=value entries. Names compare without
// case, as clientconfig.Environ compares them.
func lookupEntry(entries []string, name string) (string, bool) {
	for _, entry := range entries {
		if entryName, value, found := strings.Cut(entry, "="); found && strings.EqualFold(entryName, name) {
			return value, true
		}
	}
	return "", false
}

// untilSignal returns a context that a signal cancels, for work done before
// there is a command to pass the signal to. done stops watching and reports
// the signal, if one came.
func untilSignal(parent context.Context, signals <-chan os.Signal) (ctx context.Context, done func() error) {
	ctx, cancel := context.WithCancel(parent)
	watching, finished := make(chan struct{}), make(chan struct{})
	var stopped error
	go func() {
		defer close(finished)
		select {
		case received := <-signals:
			stopped = fmt.Errorf("stopped by a signal (%s) before the command ran", received)
			cancel()
		case <-watching:
		}
	}()
	return ctx, func() error {
		close(watching)
		<-finished
		cancel()
		return stopped
	}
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

func removeWorkspace(workspace *clientconfig.Workspace, stderr io.Writer) {
	if err := workspace.Close(); err != nil {
		_, _ = fmt.Fprintf(stderr, "maze auth exec: could not remove %s: %v\n", workspace.Dir(), err)
	}
}

// grantedFeeds reads the Feeds the Token covers from PackageMaze's answer:
// its own fields for one Feed, one feeds entry each for several.
func grantedFeeds(result output.Result, allowInsecureLocalhost bool) ([]clientconfig.Feed, error) {
	if len(result.Feeds) == 0 {
		feed, err := clientconfig.NewFeed(result.Feed, result.ArtifactProtocol, result.FeedBaseURL, allowInsecureLocalhost)
		return []clientconfig.Feed{feed}, err
	}
	var entries []struct {
		Feed             string `json:"feed"`
		ArtifactProtocol string `json:"artifact_protocol"`
		FeedBaseURL      string `json:"feed_base_url"`
	}
	if err := json.Unmarshal(result.Feeds, &entries); err != nil {
		return nil, errors.New("PackageMaze's feeds list could not be read")
	}
	feeds := make([]clientconfig.Feed, 0, len(entries))
	for _, entry := range entries {
		feed, err := clientconfig.NewFeed(entry.Feed, entry.ArtifactProtocol, entry.FeedBaseURL, allowInsecureLocalhost)
		if err != nil {
			return nil, err
		}
		feeds = append(feeds, feed)
	}
	return feeds, nil
}

// describeExec names what was configured, never a value.
func describeExec(stderr io.Writer, providerLine string, feeds []clientconfig.Feed, contribution clientconfig.Contribution) {
	_, _ = fmt.Fprint(stderr, providerLine)
	for _, feed := range feeds {
		_, _ = fmt.Fprintf(stderr, "maze auth exec: %s Feed %s at %s\n", feed.ArtifactProtocol, feed.Reference, feed.BaseURL)
	}
	_, _ = fmt.Fprintf(stderr, "maze auth exec: set %s\n", strings.Join(contribution.Names(), ", "))
	if len(contribution.Clear) > 0 {
		_, _ = fmt.Fprintf(stderr, "maze auth exec: cleared %s\n", strings.Join(contribution.Clear, ", "))
	}
}
