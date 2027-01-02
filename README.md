# PackageMaze CLI

[PackageMaze](https://www.packagemaze.com/) is a private package registry for
npm and PyPI. It hosts the packages you publish, serves public packages from
npmjs.com and PyPI under the rules you set, and keeps a record of every version
it delivers.

`maze` is the PackageMaze command line tool. This repository contains the
public CLI source, tests, and the release pipeline that publishes the builds
[`packagemaze/setup-maze`](https://github.com/packagemaze/setup-maze) installs,
each with a checksum and a verifiable record of the build that produced it.

If a coding agent is setting up PackageMaze for you, point it at the
[Agent quickstart](https://www.packagemaze.com/docs/agent-quickstart/).
[Connect your agent](https://www.packagemaze.com/docs/connect-your-agent/)
explains how to give an agent direct access to PackageMaze.

The implemented commands are:

```sh
maze init
maze doctor
maze auth login --org <organization>
maze auth token --org <organization>
maze auth env --org <organization>
maze auth logout --org <organization>
maze auth exchange-oidc
maze auth exec -- <command>
maze auth show-identity
maze publish dist/* --feed <organization>/<feed>
```

`maze init` walks a person's machine through browser sign-in, Organization setup
or selection, and Token approval, then stores the Token Secret in the OS keyring
(never in plaintext on disk). It exits `0` on success, `2` when refused or
blocked (including in CI, where jobs use `maze auth exchange-oidc` instead), and
`75` when waiting for the browser times out.
`maze doctor` diagnoses a repository's PackageMaze setup without changing it.
`maze auth login` gets a person's machine a Token: it opens PackageMaze in the
browser, waits while you approve the request there, saves the Token Secret in
your OS keyring (macOS Keychain, Windows Credential Manager, Linux Secret
Service over D-Bus, or the in-memory Linux kernel keyring when headless — never
in plaintext on disk), saves non-secret profile metadata in your user config
directory (`packagemaze/credentials.json`, mode 0600), seeds native Python
keyring entries for any PyPI Feeds on the Token when using a desktop keyring,
and verifies it. It fails closed when no OS keyring is available and never
prints the Token.
`maze auth env` prints shell export commands (`eval "$(maze auth env --org
<organization>)"`) so `npm`, Yarn, and `pnpm` can read `${MAZE_TOKEN}` without
plaintext credentials on disk; `maze auth token` prints the raw Token Secret
for user-level credential helpers such as a `pnpm` `tokenHelper` wrapper script;
`maze auth logout` revokes the saved Token on PackageMaze (`POST
/v1/auth/token/revoke`), deletes its saved profile from `credentials.json`
(keeping mode 0600), and removes its Token (plus unshared PyPI keyring entries)
from the OS keyring; pass `--all` to log out of every saved profile. When the
server cannot be reached, does not support self-revocation, or reports the Token
is already expired or revoked, local credentials are still removed and the
command reports whether server revocation succeeded. `maze publish` and `maze doctor` read the saved OS keyring Token when
`MAZE_TOKEN` is unset. Each Feed gets the profile saved for its own
Organization; `--profile <name>` picks the profile for its Organization's Feeds
only. A profile never serves another Organization's Feeds. In CI a profile is
read only when `--profile` names it. The profile also records the Package
Client Domain (`--package-client-url` or `MAZE_PACKAGE_CLIENT_URL` at login):
`maze publish`, `maze auth token`, and `maze auth env` refuse a profile whose
Token expired or that was saved for another Package Client Domain, and `maze
publish` also refuses a set but empty `MAZE_TOKEN`; `maze doctor` warns about
all three, and about several profiles for one Organization, without ever
writing files or modifying the OS keyring. `maze auth exchange-oidc` exchanges
a job's workload identity token for a short-lived PackageMaze Token. `maze auth
exec` does the same exchange and runs a command with its package clients signed
in to the Feeds. `maze auth show-identity` prints the claims in the job's
identity token without signing in. `maze publish` sends local artifact facts to
PackageMaze, executes the returned backend plan, uploads bytes, and waits for
Publish Finalization by default. Local and staging development use the normal
endpoint overrides.

## Build And Test

From this repository:

```sh
go mod download
go test ./...
go vet ./...
go build -o bin/maze ./cmd/maze
```

The built binary is written to:

```sh
bin/maze
```

Linux, macOS, and Windows are officially supported targets: the same commands
work on each platform (with a `bin\maze.exe` build output on Windows), and
`go test ./...` must pass on all three.

Useful development commands:

```sh
go run ./cmd/maze --help
go run ./cmd/maze version
# --provider manual is for local development against a local API only.
MAZE_OIDC_TOKEN="$OIDC_TOKEN" go run ./cmd/maze auth exchange-oidc --base-url http://127.0.0.1:8787 --allow-insecure-localhost --provider manual --feed <organization>/<feed> --purpose install
MAZE_TOKEN="$PACKAGE_MAZE_TOKEN" go run ./cmd/maze publish dist/* --feed <organization>/<feed>
```

## API Contract

PackageMaze's existing API Domain uses `/v1` routes, so this CLI defaults to:

```text
https://api.packagemaze.com/v1
```

The exchange client posts to:

```text
POST /v1/auth/workload-token
```

Wrapper actions and orbs can correlate the Tokens they request during one
setup invocation without sending generic client metadata:

```sh
maze auth exchange-oidc \
  --feed <organization>/<feed> \
  --purpose install \
  --setup-invocation-id setup-maze_0123456789abcdef0123456789abcdef
```

`--setup-invocation-id` takes precedence over
`MAZE_SETUP_INVOCATION_ID`. The value is optional, non-secret, and limited to
160 letters, numbers, dots, underscores, colons, or hyphens. Wrappers should
generate one stable random id per invocation and prefix it with their own name,
for example `setup-maze_…` or `circleci-maze-orb_…`.

The prefix is caller-supplied provenance, not provider-signed Build evidence.
PackageMaze uses the opaque id only for correlation; neither the CLI nor the
service infers human intent from it. Legacy `--client-context-json` remains
accepted for explicit rolling compatibility, but its contents are
caller-supplied and unverified; it is not the Build evidence or correlation
contract. The CLI collects no CI environment metadata automatically, with one
exception: on CircleCI it sends the fixed allowlist described under
[CircleCI](#circleci).

PackageMaze returns the server-derived human-facing Build reference separately.
JSON, `github-output`, and shell output emit `build_number` and canonical
`build_url`; shell output names them `MAZE_BUILD_NUMBER` and `MAZE_BUILD_URL`.
Token-only output remains exactly the Token Secret followed by a newline. Use
the URL with PackageMaze's Build Report surfaces; do not derive either value
from `setup_invocation_id`.

The response `purpose` remains the requested exchange purpose (`install`,
`publish`, `docker-build`, or `test`). PackageMaze stores the resulting
short-lived credential with Token Purpose `cicd`; that server-side Token
classification does not replace the exchange purpose in CLI output.

Use `--base-url` to change the API Domain base URL or `--api-url` to override
the full API root. `http` URLs are rejected unless they target localhost and
`--allow-insecure-localhost` is set.

## Usage

```sh
maze auth exchange-oidc \
  --feed <organization>/<feed> \
  --purpose install
```

Where the identity token comes from decides what the request names:

- **Built-in platforms.** On GitHub Actions and CircleCI, `maze` requests the
  job's identity token itself (the Actions token request URL, or
  `circleci run oidc get`) and names that platform as the request's
  `provider`.
- **Any other platform** PackageMaze has an access rule for, such as GitLab
  CI/CD or a sandbox, is a custom platform. Request the platform's identity
  token for the audience `https://api.packagemaze.com` and pass it in:

  ```sh
  <your platform's token command> | maze auth exchange-oidc \
    --identity-token-stdin \
    --feed <organization>/<feed> \
    --purpose install
  ```

  A supplied token names no `provider`: PackageMaze selects the verifier from
  the token's issuer. On GitLab CI/CD, for example, request the token with
  `id_tokens` into `MAZE_OIDC_TOKEN`:

  ```yaml
  id_tokens:
    MAZE_OIDC_TOKEN:
      aud: https://api.packagemaze.com
  script:
    - maze auth exchange-oidc --feed <organization>/<feed> --purpose install
  ```

- **Injected identity.** When the platform's egress proxy adds the identity
  token to the request itself, pass `--identity-token-injected`; see
  [Injected Identity](#injected-identity).

A supplied token is read from, in order: `--identity-token-file <path>`,
`--identity-token-stdin`, then the environment variable `--identity-token-env`
names (default `MAZE_OIDC_TOKEN`), then `MAZE_IDENTITY_TOKEN`. On GitHub
Actions a file or stdin token replaces the job's own; an environment token
does not. On CircleCI an environment token replaces `circleci run oidc get`.
The token never appears in arguments or output. PackageMaze accepts an
identity token once, so request a fresh one for each exchange.

Each exchange carries a `retry_secret`: 32 random bytes `maze` generates for
it and keeps only in memory. When the answer is lost (the request fails in
transit, except on a certificate failure, or a 2xx answer cannot be read) or
PackageMaze answers 429, 502, 503 or 504, `maze` resends the identical
request with the same identity token and secret, and PackageMaze revokes the
Token the first attempt minted and returns a new one. Any other answer, such
as `oidc_assertion_replayed`, ends the exchange with PackageMaze's error.
`maze` waits 1, 2, 4, 8, then 15 seconds between attempts, or longer when
`Retry-After` asks, and prints one line per retry on stderr. It stops
retrying at the identity token's `exp` or 2 minutes after the first attempt,
whichever is sooner; 2 minutes when it cannot read `exp` or the platform
injects the token. `maze auth exec` retries the same way. `retry_secret` needs a PackageMaze server that accepts
it.

`--oidc-token-file`, `--oidc-token-stdin`, and `--oidc-token-env` are the
earlier names of these flags. They keep working, and giving both names of one
flag is an error.

`--provider` names a provider explicitly, and an explicit name is always sent:
`github` or `circleci` for a built-in platform, `oidc` for PackageMaze's
generic verifier, or `manual` for local development against a local API
(never chosen automatically). `--provider auto`, the default, names one only
when `maze` requested the token from a built-in platform itself. `--verbose`
prints which provider was named, or that none was.

PackageMaze decides what the identity may do: a publish Token needs a publish
access rule on the Feed.

Some platforms do not sign the job's git ref or commit. When the platform's
setup in PackageMaze asks for them, pass the job's own values with
`--ref <value>` and `--commit <value>` (each trimmed, at most 256 characters).
The request then carries `"reported": {"ref": ..., "commit": ...}` with only
the values given. PackageMaze shows them as Reported: they are not verified and
cannot be used in an access rule. These flags need a PackageMaze server that
accepts them; without them the request is unchanged.

To install from several Feeds of one Organization, repeat `--feed` (up to 20
times) and sign in once:

```sh
maze auth exchange-oidc \
  --feed <organization>/<feed> \
  --feed <organization>/<another-feed> \
  --purpose install
```

One Token covers all of them. `--format json` carries PackageMaze's `feeds`
list (`feed`, `feed_base_url`, and `artifact_protocol` for each Feed) in place
of the single-Feed fields. `--format shell` exports `MAZE_FEEDS` (the Feed
references, space-separated) in place of `MAZE_FEED`, `MAZE_FEED_BASE_URL`,
and `MAZE_ARTIFACT_PROTOCOL`. `--format github-output` adds the output
`<output-name>-feeds` (for example `token-feeds`) holding the Feed references
as a JSON array, in place of `artifact_protocol` and `feed_base_url`.
`--purpose publish` takes one Feed. Several Feeds need a PackageMaze server
that accepts them.

Required flags:

- `--feed <organization>/<feed>`, repeatable
- `--purpose {install | publish | docker-build | test}`

`--package <package-name>` is optional with `--purpose publish` and has no
effect on what the Token may publish.

Output formats:

- `--format token`
- `--format json` or `--json`
- `--format shell`
- `--format github-output`

For local API development only, point the same command at the local API root
and provide a token through stdin, a file, or an environment variable with
`--provider manual`:

```sh
printf '%s' "$OIDC_TOKEN" | maze auth exchange-oidc \
  --base-url http://127.0.0.1:8787 \
  --allow-insecure-localhost \
  --provider manual \
  --identity-token-stdin \
  --feed <organization>/<feed> \
  --purpose install \
  --format json
```

## Run A Command With Feed Access

`maze auth exec` takes every `maze auth exchange-oidc` flag, including
repeated `--feed`, then runs the command after `--` with temporary
package-client configuration for each Feed the Token covers:

```sh
maze auth exec --feed <organization>/<feed> --purpose install -- npm ci
maze auth exec \
  --feed <organization>/<npm-feed> --feed <organization>/<pypi-feed> \
  --purpose install -- make install
maze auth exec --feed <organization>/<hex-feed> --purpose install -- mix deps.get
maze auth exec --feed <organization>/<nuget-feed> --purpose install -- dotnet restore
maze auth exec --feed <organization>/<maven-feed> --purpose install -- mvn verify
```

For npm Feeds it writes a private npm user config, in a new directory only
you can open (mode `0700`, file `0600`), and points `NPM_CONFIG_USERCONFIG`
at it, which npm and pnpm read:

```ini
registry=https://pkg.packagemaze.com/<organization>/<npm-feed>/
replace-registry-host=npmjs
//pkg.packagemaze.com/<organization>/<npm-feed>/:_authToken=${MAZE_TOKEN}
```

The first npm Feed is the default registry; every npm Feed gets its own
Feed-URL-scoped credential line. It also sets `COREPACK_NPM_REGISTRY` and
`COREPACK_NPM_TOKEN` for Corepack, for the first npm Feed only, because
Corepack reads one registry. It sets nothing for Yarn Berry, whose only
environment token is not scoped to a URL: name the Feed under `npmRegistries`
in the project's `.yarnrc.yml` with `npmAuthToken: "${MAZE_TOKEN}"`, which
`maze auth exec` exports. The command does not read your own npm user config,
and an inherited `NPM_CONFIG_REGISTRY` is removed because it would outrank
every npmrc file.

For PyPI Feeds it sets `PIP_INDEX_URL` and `UV_DEFAULT_INDEX` to the first
Feed's Simple URL, `https://__token__:<Token>@pkg.packagemaze.com/<organization>/<feed>/simple/`,
and, for more PyPI Feeds, `PIP_EXTRA_INDEX_URL` and `UV_INDEX` to the others.
pip merges every index; uv searches the extra ones, in `--feed` order, before
the default one. Inherited `PIP_EXTRA_INDEX_URL` and `UV_INDEX` are removed
when there is one PyPI Feed, and uv's deprecated `UV_INDEX_URL` and
`UV_EXTRA_INDEX_URL` always are, so the named Feeds are the only indexes.

For a Hex Feed it configures Hex 2.8.0 or later (Mix) and Rebar3 3.28.1 or
later. The Feed takes the place of the `hexpm` repository, so `mix.exs`,
`rebar.config`, and lockfiles need no change:

```sh
maze auth exec --feed <organization>/<feed> --purpose install -- mix deps.get
maze auth exec --feed <organization>/<feed> --purpose install -- rebar3 compile
```

It first obtains the Feed's RSA public key from `<Feed URL>/public_key` with
the Token (following no redirect, and stopping if the answer is not an RSA
public key), caching it per Feed under your user cache directory
(`packagemaze/hex/<feed-hash>/public_key.pem`) for up to 24 hours. If a command
exits non-zero after using a cached key and the Feed's key has changed, `maze`
refreshes the cached key and clears stale Hex/Rebar3 registry indexes so a
re-run uses the new key (without re-running the command itself). Both clients
check the registry files of `hexpm` against that key in place of Hex.pm's keys.
The variables it sets are:

| Variable | Value |
| --- | --- |
| `HEX_TRUSTED_MIRROR_URL`, `HEX_CDN` | the Feed URL |
| `HEX_REPOS_KEY` | the Token, for the repository |
| `HEX_API_URL` | `<Feed URL>/api` |
| `HEX_API_KEY` | the Token, for the API |
| `HEX_UNSAFE_REGISTRY`, `HEX_NO_VERIFY_REPO_ORIGIN` | `0`, which keeps the registry checks on |
| `HEX_UNSAFE_HTTPS` | `0`, which keeps Mix's check of the server's certificate on |
| `HEX_HOME` | a private per-Feed directory under the user cache directory whose `hex.config` holds only the public key (restored clean on exit so no secret persists) |
| `REBAR_GLOBAL_CONFIG_DIR` | an ephemeral private directory whose `.config/rebar3/hex.config` holds the public key (removed on exit) |
| `REBAR_CACHE_DIR` | a private per-Feed cache directory under the user cache directory |

Settings in `mix.exs`, or for `hexpm` in `rebar.config`, cannot turn those
checks off for the command. It removes inherited `REBAR_NO_VERIFY_REPO_ORIGIN`,
which would, and `HEX_OTP`. Remove any other Hex repository from `rebar.config`:
Rebar3 reads it from the Feed too, with that repository's own check settings.
Packages have to be signed for a repository named `hexpm`, which both clients
check.

Your own `~/.hex` and `~/.cache/rebar3` are neither read nor changed while the
command runs. From `~/.config/rebar3`, Rebar3 reads only its TLS and proxy
settings. That keeps Hex.pm packages and Feed packages of the same name apart
while persisting downloaded packages and registry caches per Feed (falling back
to an ephemeral directory when the user cache directory is unavailable or for
`--purpose publish`). It means that the command:

- reuses its per-Feed Hex and Rebar3 cache across runs without persisting any
  Token on disk;
- does not see your Hex.pm login, your organizations, or repositories you added
  with `mix hex.repo add`;
- does not see settings from your global `hex.config`, such as `cooldown` or
  `policy`: put them in `mix.exs` or in their `HEX_*` variables;
- does not see your global `rebar.config`, except for Rebar3's TLS and proxy
  settings. `{ssl_verify, false}` there turns off the check of the server's
  certificate. Remove it: without that check, Rebar3 can send the Token to a
  server that only pretends to be the Feed.

A `--purpose publish` Token can publish to the Feed but not read from it, so
with that purpose the command does not fetch the public key, and packages
cannot be installed. Fetch the dependencies first, with `--purpose install`,
then publish with Mix:

```sh
maze auth exec --feed <organization>/<feed> --purpose install -- mix deps.get
maze auth exec --feed <organization>/<feed> --purpose publish -- mix hex.publish --yes
```

Rebar3 cannot publish with `--purpose publish` alone: it reads the
`rebar3_hex` plugin from the Feed on every run. List `rebar3_hex` 7.5.1 or
later under `project_plugins` in the project's `rebar.config`, get a publish
Token with `maze auth exchange-oidc`, and pass it as `HEX_API_KEY` to a command
that has an install Token:

```sh
PUBLISH_TOKEN="$(maze auth exchange-oidc --feed <organization>/<feed> --purpose publish)"
export PUBLISH_TOKEN
maze auth exec --feed <organization>/<feed> --purpose install -- \
  sh -c 'HEX_API_KEY="$PUBLISH_TOKEN" rebar3 hex publish package --yes'
```

A command takes one Hex Feed, because Rebar3 applies these variables to every
repository; it can be combined with Feeds of other Artifact Protocols. Hex may
print `Failed to check for new Hex version`: it asks the repository for its own
updates without a Token. The install is not affected.

For NuGet Feeds it writes a private `NuGet.Config` and points the
`RestoreConfigFile` variable at it. MSBuild reads that variable, so `dotnet
restore`, `dotnet build`, `dotnet add package`, and `msbuild -t:Restore` use
the file for every project of a solution:

```sh
maze auth exec --feed <organization>/<feed> --purpose install -- dotnet restore
```

The package source is `https://pkg.packagemaze.com/<organization>/<feed>/v3/index.json`
and has the name `packagemaze`. Further NuGet Feeds become `packagemaze_2`,
`packagemaze_3`, and so on; a package that several of them have can come from
any of them. The variables it sets are:

| Variable | Value |
| --- | --- |
| `RestoreConfigFile` | the private `NuGet.Config`, which refers to `%MAZE_TOKEN%` |
| `NuGetPackageSourceCredentials_packagemaze` | the Token, for the source of that name |

The Feeds are the only package sources of these restores. NuGet reads neither
the project's `NuGet.Config` nor your own, so other settings in them, such as a
proxy, do not apply. A source added with `--source`, `RestoreSources`, or
`RestoreAdditionalProjectSources` serves no package, and the restore fails if
it needs one from there. Inherited `RestoreSources` and
`RestoreAdditionalProjectSources` variables are removed, because they would
change the sources. Three things are not
covered:

- `--configfile`, or `RestoreConfigFile` set in a project file or in
  `Directory.Build.props`, takes the place of the private file.
- NuGet uses a package that is already in your global packages folder
  (`~/.nuget/packages`) without asking the Feed. `maze` does not move that
  folder, so `dotnet build --no-restore` works after the command. Start with an
  empty folder, for example by setting `NUGET_PACKAGES`, when every package has
  to come from the Feed.
- Commands that do not restore through MSBuild ignore `RestoreConfigFile`.

Give those commands the file yourself, in a shell that `maze` starts:

```sh
maze auth exec --feed <organization>/<feed> --purpose install -- \
  sh -c 'dotnet tool restore --configfile "$RestoreConfigFile"'
```

| Command | How it finds the Feed |
| --- | --- |
| `dotnet tool restore`, `dotnet tool install` | `--configfile "$RestoreConfigFile"` |
| `dotnet list package --outdated` | `--config "$RestoreConfigFile"` |
| `dotnet nuget push` | `--source packagemaze --configfile "$RestoreConfigFile"` in the .NET 10 SDK; the .NET 8 SDK has no `--configfile` |
| `nuget.exe` | `-ConfigFile "$RestoreConfigFile"` |
| `dotnet new install`, and `dotnet nuget push` in the .NET 8 SDK | a `NuGet.Config` in the project, as below |
| Paket | `source <Feed URL>/v3/index.json username: "__token__" password: "%MAZE_TOKEN%" authtype: "basic"` in `paket.dependencies` |

A `NuGet.Config` in the project can name the Feed without a credential. Call
the source `packagemaze`, and the variable signs these commands in:

```xml
<configuration>
  <packageSources>
    <clear />
    <add key="packagemaze" value="https://pkg.packagemaze.com/<organization>/<feed>/v3/index.json" />
  </packageSources>
</configuration>
```

NuGet matches that credential by the source's name, not by its URL. Give the
name `packagemaze` only to the Feed: a source of that name with another address
would get the Token.

A push to the Feed signs in with the source's credential and needs no API key.
NuGet warns that no API key was provided, and sends the package twice, because
it waits to be asked for the credential. An inherited `NUGET_API_KEY` is
removed: from NuGet 7.6 a push sends it to whichever server it names, and a key
for another registry would be refused by the Feed. To push to another registry
in the same command, pass its key with `--api-key`.

To send a large package once instead of twice, give the Token to that one push
as its API key:

```sh
maze auth exec --feed <organization>/<feed> --purpose publish -- \
  sh -c 'NUGET_API_KEY="$MAZE_TOKEN" dotnet nuget push <package>.nupkg --source packagemaze --configfile "$RestoreConfigFile"'
```

The .NET 10 SDK and `nuget.exe` 7.6 or later read that variable; the .NET 8 SDK
ignores it and sends the package twice.

In CI, pass `--non-interactive` to `dotnet nuget delete`, or `-NonInteractive`
to `nuget.exe delete`. Without it they ask for confirmation, and with no input
the .NET 10 SDK cancels the delete and still exits with 0. `dotnet nuget push`
asks for nothing and has no such option.

`maze` accepts only an `https` Feed URL and never sets
`allowInsecureConnections`, so NuGet checks the server's certificate.

`dotnet` can leave build processes running for the next build. Those that the
command starts keep its environment, with the Token, in memory after `maze` has
ended. On a machine that you share or reuse, stop that with `dotnet restore
--disable-build-servers`, which `dotnet build` accepts too.

For a Maven Feed it configures Maven 3.9 or later and Gradle:

```sh
maze auth exec --feed <organization>/<feed> --purpose install -- mvn verify
maze auth exec --feed <organization>/<feed> --purpose install -- ./gradlew build
```

| Variable | Value |
| --- | --- |
| `MAVEN_ARGS` | `-s` with a private `settings.xml`, options that keep Maven's certificate check on and enable pre-emptive Basic Auth for `packagemaze` over HTTPS, then your own `MAVEN_ARGS` |
| `MAZE_GRADLE_INIT_SCRIPT` | a private Gradle init script |

In Maven, the Feed is the mirror of every repository, so `pom.xml` needs no
change. The private `settings.xml` refers to `${env.MAZE_TOKEN}`. It takes the
place of `~/.m2/settings.xml`, of the `conf/settings.xml` of the Maven
installation, of `.mvn/settings.xml`, and of files named with `-s` or `-gs`:
their mirrors, servers, and profiles do not apply. `maze` refuses a command, and
a `MAVEN_ARGS`, with Maven 4's `-is` (`--install-settings`) or `-ps`
(`--project-settings`), because packages could then come from another server. It
does not see these options in a project's `.mvn/maven.config`, where Maven 4
follows `-ps` (`--project-settings`): remove it there.

`<proxies>` in any `settings.xml` do not apply either. Name a proxy to Java
instead. Maven 3.9 reads it with the third option here, Maven 4
with the fourth:

```sh
export MAVEN_OPTS="-Dhttps.proxyHost=<host> -Dhttps.proxyPort=<port> -Daether.connector.http.useSystemProperties=true -Daether.transport.apache.useSystemProperties=true"
```

Publishing takes two Tokens, because `mvn deploy` and `gradle publish` also
download plugins and dependencies, and a publish Token cannot download. Put the
publish Token in `MAZE_PUBLISH_TOKEN` and run the command with an install Token:

```sh
MAZE_PUBLISH_TOKEN="$(maze auth exchange-oidc --feed <organization>/<feed> --purpose publish)"
export MAZE_PUBLISH_TOKEN
maze auth exec --feed <organization>/<feed> --purpose install -- \
  mvn deploy -DaltDeploymentRepository=packagemaze-publish::https://pkg.packagemaze.com/<organization>/<feed>
```

The private `settings.xml` gives `MAZE_PUBLISH_TOKEN` to the repository ID
`packagemaze-publish`, which you can also use in `distributionManagement`. A
repository with an ID of your own gets no credential. Each exchange needs a
fresh identity token.

`maze` refuses a command, and a `MAVEN_ARGS`, that turns off Maven's certificate
check, such as `-Dmaven.wagon.http.ssl.insecure=true`. In Maven 4 the check can
still be turned off by choosing the `wagon` transport on the command line and
setting that option in `MAVEN_OPTS` or `.mvn/jvm.config`. Maven before 3.9 does not
read `MAVEN_ARGS` and would use Maven Central. `maze` refuses to run it when it
can tell the version of the `mvn` or `mvnw` it is given; when another program
starts Maven, check the version yourself. `mvnw` downloads Maven itself from the
address in `maven-wrapper.properties`, not from the Feed. Maven takes packages
that are already in `~/.m2/repository` from there.

Gradle has no variable that loads an init script. When the command is `gradle`
or `gradlew`, `maze` adds `--init-script` with the private script to it. When
another program starts Gradle, add it there; otherwise Gradle uses the project's
own repositories. `maze` reminds you when the directory has a Gradle build:

```sh
gradle --init-script "$MAZE_GRADLE_INIT_SCRIPT" build
```

The script sends every Maven repository that a build, its plugins, and its
settings name to the Feed, `gradlePluginPortal()` included. It leaves alone:

- `mavenLocal()` and other repositories on your disk.
- Ivy repositories, such as the one a Node.js plugin downloads Node from. Gradle
  asks them directly, without the Token, and the script names each host.
- Publishing repositories. To publish to the Feed, name it in the build with
  `credentials { username = "__token__"; password = System.getenv("MAZE_PUBLISH_TOKEN") }`
  and run `gradle publish` with the two Tokens, as for Maven above.

A repository that signs in with an HTTP header stops the build. `gradlew`
downloads Gradle itself from the address in `gradle-wrapper.properties`. The
Gradle daemon keeps its environment, with the Token, in memory after `maze` has
ended; on a machine that you share or reuse, pass `--no-daemon`.

sbt and Coursier read from the Feed too, through variables that `maze` sets.

A command takes one
Maven Feed; it can be combined with Feeds of other Artifact Protocols.

The command sees the Token as `MAZE_TOKEN` too. The Token is never printed
and never put in an argument. Only private credentials files, written for a
Maven Feed, hold it: the npm user config references `${MAZE_TOKEN}`, and the
`NuGet.Config` references `%MAZE_TOKEN%`.
`maze auth exec` never sets `cafile` or `cert` and never changes your own
configuration files. `--verbose` names the Feeds and the variables set or
removed, never a value.

`maze` exits with the command's exit status. It removes the directory when the
command ends, fails, or stops on a signal: `SIGINT`, `SIGTERM`, and `SIGHUP` are
passed to the command, and a command a signal stopped exits with 128 plus the
signal number. A `SIGKILL` leaves the directory behind, named `maze-exec-` and a
number, in the system's temporary directory. For a Maven Feed it then still
holds the Token, in files that only you can read: delete it. A Feed of any other
Artifact Protocol, a `--format`, or a missing command fails before anything
runs. Bun, Poetry, PDM, and PyPI publishing tools are not configured.

## Docker BuildKit Secret Bundle

`maze auth docker-bundle` exchanges a job's workload identity token for a
short-lived `docker-build` PackageMaze Token and writes a mode-`0600` POSIX
shell secret bundle script for the Feed's Artifact Protocol:

```sh
maze auth docker-bundle --feed <organization>/<feed>
maze auth docker-bundle \
  --feed <organization>/<feed> \
  --secret-id packagemaze_npm_app \
  --format shell
```

Stdout contains only non-secret bundle metadata (`secret_id`, `secret_path`,
`secret_args`, `secret_files`, `feed`, `feed_base_url`, `artifact_protocol`,
`expires_at`, and optional `build_number`/`build_url`); the Token Secret is
written only to the private bundle file. Pass `secret_args` to
`docker buildx build` (or `secret_files` to `docker/build-push-action`) and
source `/run/secrets/<secret_id>` inside a Dockerfile `RUN` step:

```dockerfile
RUN --mount=type=secret,id=packagemaze_npm \
    . /run/secrets/packagemaze_npm && npm ci
```

For a Hex Feed the secret ID is `packagemaze_hex`, or starts with it:

```dockerfile
RUN --mount=type=secret,id=packagemaze_hex \
    . /run/secrets/packagemaze_hex && mix deps.get
```

The official `erlang` images ship an older Rebar3, which finds no packages in a
Feed. Install 3.28.1 or later in the image first.

The Hex bundle sets what [`maze auth exec`](#run-a-command-with-feed-access)
sets for a Hex Feed. It carries the Feed's public key, read when the bundle is
made. Each `RUN` step that sources it starts with an empty package cache, so
fetch and compile dependencies in one step when `rebar3` has to download
plugins. Source the bundle in the step's own shell and do not replace that
shell with `exec`, which would skip the cleanup.

For a NuGet Feed the secret ID is `packagemaze_nuget`, or starts with it:

```dockerfile
RUN --mount=type=secret,id=packagemaze_nuget \
    . /run/secrets/packagemaze_nuget && dotnet restore
```

The NuGet bundle sets what [`maze auth exec`](#run-a-command-with-feed-access)
sets for one NuGet Feed, so the same commands need the file named:
`dotnet tool restore --configfile "$RestoreConfigFile"`. The restored packages
stay in the image's global packages folder. The `NuGet.Config` is removed when
the step ends and never holds the Token.

For a Maven Feed the secret ID is `packagemaze_maven`, or starts with it:

```dockerfile
RUN --mount=type=secret,id=packagemaze_maven \
    . /run/secrets/packagemaze_maven && mvn package
```

The Maven bundle sets what [`maze auth exec`](#run-a-command-with-feed-access)
sets for a Maven Feed. Give Gradle its init script yourself:
`gradle --no-daemon --init-script "$MAZE_GRADLE_INIT_SCRIPT" build`. The image needs Maven 3.9 or later. The bundle stops the
step when the image's `MAVEN_ARGS` turns off Maven's certificate check or names
other settings; it cannot see the options of the commands after it. Its Token
only downloads: to publish inside a build, set `MAZE_PUBLISH_TOKEN` from a
second build secret.

The bundle configures temporary package-client settings scoped to the Feed URL
and removes the temporary directory automatically when the `RUN` shell exits.

## Injected Identity

Some sandbox platforms keep the identity token outside the workload: their
egress proxy adds it to outbound requests for hosts you choose, as
`Authorization: Bearer <token>`. PackageMaze reads the identity token from
that header when the request body carries none. Pass
`--identity-token-injected` and `maze` sends no `oidc_token`, no
`Authorization` header of its own, and no `provider`, so the token's issuer
selects the verifier:

```sh
# Inside a sandbox whose platform injects its identity token into requests
# for api.packagemaze.com (E2B works this way).
maze auth exchange-oidc \
  --identity-token-injected \
  --feed <organization>/<feed> \
  --purpose install
```

The request still carries `audience` (default `https://api.packagemaze.com`,
or `--audience`); it must match the audience the platform requested the
token for. `--identity-token-injected` fails when combined with
`--identity-token-file`, `--identity-token-stdin`, an identity token in the
environment, or `--provider`. `maze auth show-identity` cannot read an
injected token.

## Show Identity

When you set up a CI or sandbox platform in PackageMaze, run
`maze auth show-identity` in a job to see which claims its identity token
carries, before any sign-in fails:

```sh
<your platform's token command> | maze auth show-identity \
  --identity-token-stdin
```

The command obtains the token exactly as `maze auth exchange-oidc` does (same
`--provider`, `--identity-token-stdin`, `--identity-token-file`,
`--identity-token-env`, `--audience`, and `--base-url`), decodes it locally,
and prints the issuer,
audience, expiry, signing algorithm and key id, then every other claim sorted
by name. `--format json` prints `{"verified": false, "header": {...},
"claims": {...}}`. The token is not verified and nothing is sent to
PackageMaze.

Every claim value is printed to the job log. The token itself and its
signature are never printed, and control characters in claim names and values
are escaped.

## Publish

```sh
maze publish dist/* --feed <organization>/<feed>
maze publish ./package-1.0.0.tgz --feed <organization>/<feed> --json
```

`maze publish` is a generic executor for PackageMaze Publish Sessions. It
computes filename, byte size, SHA-256, and content type for each path, asks the
Feed for a versioned Publish Plan, transfers each Artifact as instructed,
reports completion, and waits for PackageMaze status.
PackageMaze owns npm and PyPI package/version decisions.

Each invocation sends one opaque publication request identity. PackageMaze
returns a prepared Artifact transfer Plan, either new or resumed; `maze` follows
that Plan without exposing its storage implementation. The CLI does not carry a
legacy client-created transfer path. If Plan creation has a transient or
ambiguous failure, `maze` retries it once with the exact same request identity
and bytes so PackageMaze can safely return the already-created Plan.
When PackageMaze answers Plan creation or transfer completion with HTTP 429,
`maze` instead waits 1, 2, 4, 8, then 15 seconds between attempts, or longer when
`Retry-After` asks, and prints one line per wait on stderr. It stops when the
next attempt would come more than 2 minutes after the first.
If the transfer completion acknowledgement is lost, `maze` asks PackageMaze to
confirm the immutable Artifact and continues only when PackageMaze can do so.
If an invocation stops before the Publish Session becomes terminal, rerunning
the same ordered Artifact submission resumes the same PackageMaze Plan. The CLI
keeps only a private, expiring local recovery identity; it neither prints nor
persists temporary transfer authorization. A resumed transfer currently sends
only the Artifact parts that PackageMaze's transfer destination has not already
accepted. Independent missing parts transfer under a fixed concurrency bound;
independent Artifacts also transfer under a separate fixed bound. Credential
renewal remains future work.

While it waits for PackageMaze status, `maze` keeps checking after a network
failure, an unreadable answer, or HTTP 408, 429 or 5xx, and waits longer when a
429 or 503 carries `Retry-After`. It prints one line on stderr when checks start
to fail, and again only if they fail after one that worked. A refused certificate
or any other 4xx ends the wait. If status checks are still failing when the wait times out, the error says
that the publish result is unknown: PackageMaze may still finish it.

For .NET packages, name the `.nupkg` files:

```sh
maze publish bin/Release/*.nupkg --feed <organization>/<nuget-feed>
```

A package can have up to 1 GiB. `maze` reads the ID and version of every package
from its `.nuspec` before it sends the first one, and sends nothing when a file
is not a .NET package, is too large, or has the same ID and version as another.
Symbol packages (`.snupkg`) next to them are skipped with a line on stderr.

A Publish Session holds one .NET package, so several are published one after
another, in the given order. When one fails, `maze` starts no further one, exits
non-zero, and prints on stderr which packages are published, which one failed or
has an unknown result, and which were not started. Packages that are published
stay published. Run the same command again to continue, or to learn an unknown
result: a package that already arrived is not published twice. With more than one package, JSON output
lists every file in `artifacts`, with the state `not_started` where that applies,
and each session in `publish_sessions`; `publish_session_id` is the last one
started.

For Maven releases, name one folder that has the layout of a Maven repository.
Maven and Gradle both write such a folder without a further plugin.

With Maven:

```sh
mvn clean
mvn deploy -DaltDeploymentRepository=local::file:./target/staging
maze publish target/staging --feed <organization>/<maven-feed>
```

With Gradle, add a repository to the `maven-publish` plugin, for a build with
several projects in each of them, and run `gradle publish`:

```kotlin
publishing {
    repositories {
        maven { url = uri(rootProject.layout.buildDirectory.dir("staging")) }
    }
}
```

```sh
maze publish build/staging --feed <organization>/<maven-feed>
```

Start with an empty folder: `maze` publishes every release in it, older ones
included. It takes POMs, Gradle `.module` files, artifacts with and without a
classifier, and their `.asc` signatures. It compares checksum files with their
files and then leaves them out, together with `maven-metadata.xml`, because
PackageMaze writes both itself.

`maze` checks the whole folder before it sends anything. It stops when there is a
snapshot, a file that belongs to no release, a symbolic link, a checksum that
does not match, a release without a POM or with more than 96 files, a POM that names
another release than its folder, or a file that is too large: 1 MiB for a POM,
4 MiB for a `.module` file, 64 KiB for a signature, and 1 GiB for the others.

A release is published completely or not at all. A Publish Session holds up to
96 files, so a larger folder is split into several, always between releases.
When releases of a session fail, `maze` still waits for the others in it, which
stay published, and starts no further session. `maze` then exits non-zero and prints for each release
whether it is published, failed, has an unknown result, or was not started. With
publish approval on, each session waits for its own approval, and `maze` prints
every link. In JSON output, `artifacts` lists every file with its state, and
`publish_sessions` the releases of each session when there are several.

On a Feed with publish approval on, a publish holds its new versions until an
Organization Admin approves the Run that published them. `maze publish` still
succeeds and prints, on stderr, `<name>@<version> is waiting for an
Organization Admin's approval: <link>` for each held version. If an
Organization Admin rejected the Run, `maze publish` fails with a message saying
so. JSON output carries `publish_approval` on the session and on each Artifact.

Every request from `maze` to PackageMaze carries
`X-PackageMaze-Client-Version: maze/<version>`. PackageMaze can use that explicit
version for diagnostics and support policy without inferring it from output or
transfer details.

Authentication uses a PackageMaze Token with publish scope:

- `MAZE_TOKEN`
- `--token-file <path>`
- `--token-stdin`

Useful flags:

- `--package-client-url <url>` for local or staging Package Client Domain tests
- `--package <name>` and `--version <version>` as optional backend hints
- `--wait=false` to return after upload completion
- `--json` or `--format json` for CI-safe structured output

## Doctor

```sh
maze doctor
maze doctor --format json
maze doctor --dir packages/app --feed <organization>/<feed>
```

Run `maze doctor` in a repository when an install fails, or before setting
PackageMaze up. It is for people and for coding agents: the default output is
Markdown, `--format json` (or `--json`) is the same report as data, and the
exit code is non-zero only when a check failed.

It reads the committed package-client configuration in the directory and its
parents up to the repository root: `.npmrc`, `.yarnrc.yml`, `bunfig.toml`,
`pnpm-workspace.yaml`, `package.json` (`publishConfig`), `requirements*.txt`,
`pip.conf`, `pyproject.toml` (uv, Poetry, PDM), `uv.toml`, `Pipfile`,
`mix.exs`, `mix.lock`, `rebar.config`, `NuGet.Config` and MSBuild project files,
`pom.xml`, `settings.xml`, `.mvn`, Gradle build scripts, `gradle.properties`,
and `.github/workflows/*.yml` steps that use
`packagemaze/setup-maze` or Hex settings. It also reads index variables such
as `PIP_INDEX_URL` and `NPM_CONFIG_REGISTRY`, and in a Hex project the `HEX_`
variables. From those it says which Feed the repository points at, or that none does.

Every check has a stable `code`, a `status` (`pass`, `warning`, `fail`), a
`summary` of what was observed, and a `remediation` naming the next step. The
checks are Feed Doctor's vocabulary applied locally:

- the URL shape each client needs: the Feed Base URL with its trailing slash
  for npm clients, the `/simple/` URL for pip, uv, Poetry, and PDM, the
  `/legacy/` URL for publishing, `/v3/index.json` for NuGet clients;
- PackageMaze as the only index, with no `--extra-index-url`, supplemental
  Poetry source, non-default uv index, or scope routed elsewhere;
- committed credentials, including the pnpm case where a committed
  `${MAZE_TOKEN}` placeholder is ignored;
- the pnpm registry description, `permissions.id-token: write` next to
  setup-maze, and workflows minting Tokens for a different Feed;
- whether `MAZE_TOKEN` (or the variable named with `--token-env`) is set, or
  which profile `maze auth login` saved each Organization uses (in JSON,
  `token.organizations` lists `{"organization", "source": {"kind": "env" |
  "profile", "name"}}`), and
  exactly what to set and where to get one when neither is.

With a Token set, the command makes one read-only request per configured Feed,
exactly as that Feed's package client would: `GET <Feed Base URL>-/whoami` with
the Token as a Bearer credential for npm Feeds, `GET <Feed Base URL>simple/`
with `__token__` Basic credentials for PyPI Feeds, `GET <Feed Base URL>public_key`
with the Token as the whole `Authorization` value for Hex Feeds, `GET <Feed Base
URL>v3/index.json` with `__token__` Basic credentials for NuGet Feeds, `GET <Feed Base URL>` with
the same credentials for Maven Feeds. The answer proves the Token
is accepted for reads (`read_token_ready`), rejected
(`read_token_rejected`), paused (`read_token_paused`), or that no Feed answers
at that address (`feed_not_found`). A refusal does not say whether the
Token cannot read the Feed or no such Feed exists, so the report names both. The one
exception is a paused Token: while an Organization requires single sign-on, a
member's own Token is paused until that member signs in through the
Organization's identity provider once, and the report gives PackageMaze's own
sentence saying so, on one line, with any Token value redacted. `--offline` skips the request
and reads no saved profile unless `--profile` names one.

With `--feed` and no client file that tells the Artifact Protocol, the command
asks as each package client in turn until one is answered. It stops at the first
refusal, except that a Hex Feed refuses a PyPI client, so it still asks as a Hex
client after that one.

### Hex projects

For Mix (Hex 2.8.0 or later) and Rebar3 (3.28.1 or later, with `rebar3_hex`
7.5.1 or later), `maze doctor` checks:

- repository URLs, without a trailing slash: the Feed URL itself for a
  repository the client calls `hexpm`, or `<feed>/repos/<name>` for one it calls
  `<name>`. The APIs are `<feed>/api` and `<feed>/api/repos/<name>`. A name that
  does not match its URL fails the client's origin check;
- mirror settings: `HEX_TRUSTED_MIRROR_URL` wins over `HEX_MIRROR`, so setting
  both is fine, but a Feed set only as `HEX_MIRROR` fails because Mix sends that
  kind of mirror no Token;
- a repository key that Mix would exchange at hex.pm because no Feed
  API URL is set and `--no-oauth-exchange` was not used;
- the Feed's public key: Hex clients verify `hexpm` with Hex.pm's own keys until
  they are given another. A missing `repo_public_key` in `rebar.config` is
  reported; Mix keeps the key in user-level configuration, so for a mirror
  setting the report says it was not determined;
- `HEX_UNSAFE_REGISTRY`, `HEX_NO_VERIFY_REPO_ORIGIN`, and their `mix.exs` and
  `rebar.config` forms, reported as `registry_verification_disabled`;
- literal keys in `mix.exs`, `rebar.config`, and workflows. A reference such as
  `${{ secrets.HEX_API_KEY }}` is correct and is not reported;
- repositories in `rebar.config` that let Rebar3 take packages from elsewhere.

`mix.exs` is code and is never run: only literal values in its `hex:` list are
read, and the report lists anything computed under `not_checked`. `mix.lock`
names repositories, not URLs, and a mirror keeps the name `hexpm`, so the
report never says where a locked package came from. Repositories saved with
`mix hex.repo add` are user-level configuration and are not read.

When the Token is accepted, the report gives the `SHA256:` fingerprint of the
Feed's public key, in the form `--fetch-public-key` expects.

### .NET projects

`maze doctor` reads every `NuGet.Config` from the repository root down to the
directory, as NuGet merges them, and `Directory.Build.props`,
`Directory.Build.targets`, `Directory.Packages.props`, and the C#, F#, and
Visual Basic projects in the directory or in its `.sln` and `.slnx` files. It
checks:

- the package source: `<feed>/v3/index.json` over `https`;
- where else packages can come from: a second source, `RestoreSources` or
  `RestoreAdditionalProjectSources` in a project, or your user-level sources when
  the file has neither `<clear />` nor a `packageSourceMapping`. Either of the
  two keeps user-level sources out. A folder used as a source is not reported;
- secrets in `packageSourceCredentials` and `apikeys`. A reference such as
  `%MAZE_TOKEN%` is correct and is not reported;
- `allowInsecureConnections` and `disableTLSCertificateValidation`, reported as
  `insecure_connection_allowed`;
- `signatureValidationMode` set to `require`, reported as
  `signature_validation_blocks_packages`: NuGet then refuses unsigned packages,
  and signed ones whose signer is not listed in `trustedSigners`.

MSBuild files are programs and are never run: only literal values are read, and
the report lists computed ones under `not_checked`.

A NuGet Feed's service index also answers a Token that can only publish, so
`read_token_ready` for a NuGet Feed does not prove Read access.

### Maven and Gradle projects

`maze doctor` reads the `pom.xml` files of the directory, its parents, and its
modules, a committed `settings.xml` or `.mvn/settings.xml` or the one that
`.mvn/maven.config` names, and the arguments in `.mvn`, `MAVEN_OPTS`, and
`MAVEN_ARGS`. For Gradle it reads the settings and build scripts of the
directory, its parents, and the projects it includes, and `gradle.properties`.
It checks:

- the repository address: the Feed Base URL, with or without the slash at the
  end, over `https`;
- where else packages can come from: other repositories, `mavenCentral()` and
  its like, and Maven Central itself. Maven adds Central to every build and uses
  it when the Feed does not serve a package, unless a mirror covers it or the
  Feed's repository has the ID `central`;
- secrets in `settings.xml`, including an `Authorization` header under
  `httpHeaders`, in build scripts, and in `gradle.properties`, and a Token
  anywhere in a POM or in `.mvn`. A reference such as `${env.MAZE_TOKEN}` is
  correct and is not reported;
- switches that turn off the certificate check, and Gradle's
  `allowInsecureProtocol`, reported as `insecure_connection_allowed`. Maven 3.9
  ignores `maven.wagon.http.ssl.insecure` unless the wagon transport is on, and
  has `aether.connector.https.securityMode` instead; Maven 4 calls it
  `aether.transport.https.securityMode`. Both take a repository ID at the end.

Build scripts are programs and are never run: only literal addresses are read,
and the report lists computed ones under `not_checked`.

Security notes specific to `maze doctor`:

- It never writes a file and never prints a Token value. URLs are printed
  without credentials, and every output passes through redaction.
- It contacts only the Package Client Domain (`https://pkg.packagemaze.com`,
  or `--package-client-url` / `MAZE_PACKAGE_CLIENT_URL` for local and staging
  stacks). A URL on any other host is reported as not PackageMaze and is never
  requested.
- It does not read user-level client configuration (`~/.npmrc`, pip or uv
  credentials, Poetry's auth store, `~/.hex/hex.config`, the user's
  `NuGet.Config`, `~/.m2/settings.xml`, `conf/settings.xml` of the Maven
  installation, `~/.gradle/gradle.properties`); the report lists that
  under `not_checked`.

## GitHub Actions

```yaml
permissions:
  contents: read
  id-token: write

steps:
  - uses: actions/checkout@v4
  - id: packagemaze
    uses: packagemaze/setup-maze@v0.0.7
    with:
      feed: <organization>/<feed>
      purpose: install
  - run: npm ci
    env:
      NODE_AUTH_TOKEN: ${{ steps.packagemaze.outputs.token }}
```

Use `maze auth exchange-oidc` directly when building wrapper actions or
troubleshooting token exchange. For workflow outputs:

```sh
maze auth exchange-oidc \
  --feed <organization>/<feed> \
  --purpose install \
  --format github-output \
  --output-name package_maze_token
```

The `github-output` format writes the requested Token output plus
`artifact_protocol`, `feed_base_url`, `build_number`, and `build_url` so wrapper
actions can choose protocol-specific setup, use
canonical registry URLs, and link users or Agents to the exact Build without
asking workflows to duplicate Feed metadata. For several Feeds it writes
`<output-name>-feeds` in place of `artifact_protocol` and `feed_base_url`.

The `shell` format writes `MAZE_TOKEN`, `MAZE_TOKEN_EXPIRES_AT`, `MAZE_FEED`,
`MAZE_FEED_BASE_URL`, `MAZE_PURPOSE`, `MAZE_ARTIFACT_PROTOCOL`,
`MAZE_BUILD_NUMBER`, and `MAZE_BUILD_URL` exports for wrapper
actions that need to consume exchange metadata without using GitHub step
outputs; for several Feeds, `MAZE_FEEDS` replaces the three single-Feed
exports. Build exports are omitted when an older PackageMaze deployment does
not return a Build reference during a rolling upgrade.

## CircleCI

Provide `MAZE_OIDC_TOKEN` or install the CircleCI CLI in the job so the command
can run:

```sh
circleci run oidc get --claims '{"aud":"https://api.packagemaze.com"}'
```

Then run:

```sh
maze auth exchange-oidc --feed <organization>/<feed> --purpose install
```

When `maze` runs `circleci run oidc get` itself, the request names the
`circleci` provider; a token supplied through `MAZE_OIDC_TOKEN` names none and
its issuer selects the verifier.

PackageMaze publishes only with an identity token no earlier exchange used. A
CircleCI token carries no unique ID, so two requested in the same second are the
same token. When `maze` runs `circleci run oidc get` itself to publish and
PackageMaze reports `oidc_assertion_replayed`, `maze` waits one second and
requests a fresh identity token once; a token you supply in `MAZE_OIDC_TOKEN`
must be requested fresh for each publish.

The command also sends a fixed, non-secret allowlist of CircleCI's built-in job
environment for Build reporting: job number and URL, job name, parallel node
position, pull request and repository URLs, and commit SHA. PackageMaze validates
this context against the signed CircleCI identity where possible and labels it
as client reported; it never affects CI access rules or Token scopes.

## Manual Token Input

`--provider manual` is for local development against a local PackageMaze API
only; `maze` never chooses it. Like every token input, it avoids a plain
`--identity-token` flag so token values do not leak into shell history or
process listings.

```sh
printf '%s' "$OIDC_TOKEN" | maze auth exchange-oidc \
  --base-url http://127.0.0.1:8787 \
  --allow-insecure-localhost \
  --provider manual \
  --identity-token-stdin \
  --feed <organization>/<feed> \
  --purpose install
```

## Security Notes

- The raw identity token is never printed.
- The PackageMaze Token is printed only through the requested output format.
- `--verbose` writes non-secret diagnostics to stderr.
- `github-output` writes to `$GITHUB_OUTPUT` and emits an `add-mask` workflow
  command for the PackageMaze Token.
- Tokens are not written to project files or persistent config.

## Repository CI And Releases

All builds for this repository run on standard GitHub-hosted Actions runners.

[`.github/workflows/test.yml`](.github/workflows/test.yml) runs on every pull
request and push to `main` with a native matrix over the officially supported
platforms:

- Linux (`ubuntu-24.04`): `gofmt`, `go vet`, `go test ./...`,
  and a build plus `maze version` smoke test.
- macOS (`macos-15`, Apple Silicon): `go vet`,
  `go test ./...`, build, and smoke test.
- Windows (`windows-2025`): `go vet`, `go test ./...`, build,
  and smoke test. Tests that drive the Linux-only bash release pipeline skip
  themselves on Windows.

[`.github/workflows/release.yml`](.github/workflows/release.yml) reuses that
test matrix as a gate, then `scripts/build-release-assets.sh` cross-compiles
every official target and writes SHA-256 checksums. The official release
assets are:

- `maze_linux_amd64.tar.gz`
- `maze_linux_arm64.tar.gz`
- `maze_darwin_arm64.tar.gz`
- `maze_windows_amd64.zip` (contains `maze.exe`)
- `maze_checksums.txt`

Pushing a `v*` tag runs the same test and build jobs, attaches GitHub build
provenance attestations for the checksummed assets, and then runs
`scripts/publish-release.sh` with the workflow's own `GITHUB_TOKEN` to create
the GitHub release for the tag, resume a draft, or verify an immutable rerun
without mutating assets.

A release can also be cut without pushing a tag: run the Release workflow
manually from `main` with a `v*` `release_tag` input. The dispatched run fails
if the tag already exists on a different commit; otherwise publishing the
GitHub release creates the tag on the dispatched `main` commit.

The release workflow requires no external runner app and stores no long-lived
credentials.

## Production Readiness

The initial command is a usable first slice. The broader bar for a robust,
portable, best-in-class CLI is tracked in
[`docs/production-readiness.md`](docs/production-readiness.md).
