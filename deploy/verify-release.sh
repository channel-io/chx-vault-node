#!/usr/bin/env bash
# Checks that release.json was signed by this repository's release workflow, on a GitHub-hosted runner,
# for the given version tag.
#   deploy/verify-release.sh VERSION DIR    (DIR holds release.json and release.json.sigstore.json)
set -euo pipefail
version=${1:?version} dir=${2:?dir}
repo=${REPO:-channel-io/chx-vault-node}
gh attestation verify "$dir/release.json" --bundle "$dir/release.json.sigstore.json" -R "$repo" \
  --signer-workflow "$repo/.github/workflows/release.yml" --source-ref "refs/tags/$version" \
  --predicate-type "https://github.com/$repo/release/v1" --deny-self-hosted-runners >&2
python3 - "$dir/release.json" "$version" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
assert r["version"] == sys.argv[2], "release.json is for " + r["version"]
PY
