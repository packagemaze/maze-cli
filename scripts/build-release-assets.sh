#!/usr/bin/env bash

set -euo pipefail

: "${RELEASE_COMMIT:?RELEASE_COMMIT is required}"

if [[ "$RELEASE_COMMIT" == *$'\n'* || "$RELEASE_COMMIT" == *$'\r'* || ! "$RELEASE_COMMIT" =~ ^[0-9a-fA-F]{7,64}$ ]]; then
  printf 'maze CLI release commit must be a 7-64 character hexadecimal commit SHA.\n' >&2
  exit 1
fi

release_tag="${RELEASE_TAG:-v0.0.0-dev}"
if [[ "$release_tag" == *$'\n'* || "$release_tag" == *$'\r'* || ! "$release_tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
  printf 'maze CLI release tags must use v* (vMAJOR.MINOR.PATCH with optional -prerelease).\n' >&2
  exit 1
fi
version="${release_tag#v}"

dist_dir="${DIST_DIR:-dist}"
mkdir -p "$dist_dir"
dist_path="$(cd "$dist_dir" && pwd)"

if command -v sha256sum >/dev/null 2>&1; then
  sha256_tool=(sha256sum)
else
  sha256_tool=(shasum -a 256)
fi

build_date="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
ldflags="-s -w -X github.com/packagemaze/maze-cli/internal/version.Version=${version} -X github.com/packagemaze/maze-cli/internal/version.Commit=${RELEASE_COMMIT} -X github.com/packagemaze/maze-cli/internal/version.Date=${build_date}"

for target in linux/amd64 linux/arm64 darwin/arm64 windows/amd64; do
  goos="${target%/*}"
  goarch="${target#*/}"
  platform="${goos}_${goarch}"
  binary="maze"
  if [ "$goos" = "windows" ]; then
    binary="maze.exe"
  fi
  work_dir="$(mktemp -d)"
  CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" go build -trimpath -ldflags "$ldflags" -o "${work_dir}/${binary}" ./cmd/maze
  if [ "$goos" = "windows" ]; then
    (cd "$work_dir" && zip -q -X "${dist_path}/maze_${platform}.zip" "$binary")
  else
    # macOS tar would add a ._maze AppleDouble entry for the binary's extended attributes.
    COPYFILE_DISABLE=1 tar -C "$work_dir" -czf "${dist_path}/maze_${platform}.tar.gz" "$binary"
  fi
  rm -rf "$work_dir"
done

(cd "$dist_path" && "${sha256_tool[@]}" maze_*.tar.gz maze_*.zip > maze_checksums.txt)
