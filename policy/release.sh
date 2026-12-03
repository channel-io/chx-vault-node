#!/usr/bin/env bash
# Makes the container policy of each region for a built image and prints release.json.
#   policy/release.sh VERSION IMAGE@DIGEST SKR@DIGEST > release.json
# Needs Linux (az confcom does not run on macOS), Docker, and az with the confcom extension.
# confcom reads the images from the Docker daemon, which pulls them by digest.
set -euo pipefail

version=${1:?version} image=${2:?image@digest} skr=${3:?skr@digest}
case "$image$skr" in *@sha256:*@sha256:*) ;; *) echo "pin both images by digest" >&2; exit 1 ;; esac
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d) && trap 'rm -rf "$work"' EXIT

docker pull -q "$image" >&2
docker pull -q "$skr" >&2

regions=()
for region in kr jp; do
  t=$work/$region.json
  python3 "$here/template.py" template --region "$region" --image "$image" --skr "$skr" >"$t"
  # No exec rules: nobody can start a process in the containers. stdio stays on for the node's logs,
  # which hold no secrets.
  az confcom acipolicygen --template-file "$t" --enable-stdio -y >&2
  regions+=("$region=$t")
done

POLICY_DIR=$here python3 - "$version" "$image" "$skr" "${regions[@]}" <<'PY'
import json, os, sys
version, image, skr, *regions = sys.argv[1:]
sys.path.insert(0, os.environ["POLICY_DIR"])
import template as tp
out = {"version": version, "commit": os.environ.get("GITHUB_SHA", ""), "image": image, "skr": skr, "regions": {}}
for r in regions:
    name, path = r.split("=", 1)
    t = json.load(open(path))
    out["regions"][name] = {
        "location": tp.REGIONS[name]["location"],
        "maa": tp.REGIONS[name]["maa"],
        "hostdata": tp.hostdata(t),
        "ccePolicy": t["resources"][0]["properties"]["confidentialComputeProperties"]["ccePolicy"],
    }
json.dump(out, sys.stdout, indent=2)
print()
PY
