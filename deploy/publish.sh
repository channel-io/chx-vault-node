#!/usr/bin/env bash
# Publishes the GitHub release of a version tag from the files its release workflow signed.
#   deploy/publish.sh VERSION
# The workflow cannot create the release itself (see .github/workflows/release.yml). This script takes
# the workflow's artifact, checks the signature, and attaches both files to the release. Who runs it
# does not matter to a verifier: the signature ties release.json to the workflow and the commit.
set -euo pipefail
version=${1:?usage: publish.sh VERSION}
repo=${REPO:-channel-io/chx-vault-node}
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d) && trap 'rm -rf "$work"' EXIT

run=$(gh run list -R "$repo" --workflow release.yml --branch "$version" --status success --limit 1 --json databaseId -q '.[0].databaseId')
[ -n "$run" ] || { echo "no successful release run for $version" >&2; exit 1; }
gh run download "$run" -R "$repo" -n release -D "$work"
"$here/verify-release.sh" "$version" "$work"

flags=()
case "$version" in *-*) flags+=(--prerelease) ;; esac
image=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["image"])' "$work/release.json")
gh release create "$version" "$work/release.json" "$work/release.json.sigstore.json" -R "$repo" --verify-tag \
  --title "$version" --notes "Image: \`$image\`. Policy hashes are in release.json, signed by the release workflow (release.json.sigstore.json)." \
  ${flags[@]+"${flags[@]}"}
