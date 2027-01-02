# PackageMaze CLI Agent Notes

- Keep the executable name `maze`.
- Keep this repository limited to CLI source, tests, docs, and release
  automation.
- **Thin, protocol-agnostic CLI invariant:** `maze` owns universal PackageMaze
  primitives only — OS-keyring local authentication (`init`, `auth login`,
  `logout`, `token`, `env`), workload OIDC token exchange (`auth exchange-oidc`,
  `auth show-identity`), generic `MAZE_TOKEN` / `MAZE_TOKEN_FILE` subprocess
  delivery (`auth exec`), and PackageMaze Publish Session execution (`publish`).
  Never add package-client config generators, BuildKit shell bundle scripts,
  or local repository/client config linters to `maze-cli`. How customers
  configure their package clients, Dockerfiles, and CI workflows belongs to
  them and their agents, not `maze`.
- Use `go test ./...`, `go vet ./...`, `gofmt`, and `go build ./cmd/maze`.
- CI runs on GitHub Actions using standard GitHub-hosted runners from
  `.github/workflows/`. Linux, macOS, and Windows are officially tested
  targets: keep `go test ./...` passing on all three, and skip only tests
  that drive the Linux-only bash release pipeline.
- Release automation lives in `scripts/` and publishes GitHub release assets
  for linux/amd64, linux/arm64, darwin/arm64, and windows/amd64.
- Keep command constructors dependency-injected so tests never need real
  network calls, shell commands, or developer machine credentials.
- Preserve PackageMaze product terminology.
- Treat PackageMaze as artifact-protocol-first. Do not describe CLI behavior as
  language-first.
- Align CLI command names, API paths, and MCP capability names when a workflow
  crosses surfaces.
- Do not add a plain `--oidc-token` flag. Prefer stdin, files, or environment
  variables so tokens do not leak through shell history or process listings.
- Do not log raw OIDC tokens or PackageMaze Token Secrets.
- Keep stdout for requested machine-readable data and stderr for human
  diagnostics.
- Test local and staging workflows with endpoint overrides or dependency
  injection rather than alternate product-visible command modes.
