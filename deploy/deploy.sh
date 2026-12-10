#!/usr/bin/env bash
# Deploys the Vault nodes of one region from a release. The policy comes from the release, so this
# runs anywhere az runs, macOS included.
#
#   GROUP=<resource group> STORAGE=<storage account> deploy/deploy.sh v0.1.0 kr
#
# Settings (environment):
#   GROUP      resource group of the region (it must exist)
#   STORAGE    storage account for the log (created when missing, in GROUP)
#   PREFIX     node name prefix (default vault-node); node i is named $PREFIX-$region-$i
#   NODES      number of nodes (default 2)
#   STATE      directory for the CA, the bearer token and the server settings (default ~/.vault-node/$GROUP)
#   LOCK_LOG   1 locks the log retention policy. Nobody can shorten or remove it afterwards, nor delete
#              the storage account while entries are retained. Use it in production.
#   LOG_DAYS   days each log entry is kept (default and minimum 30). The container keeps an entry
#              unchanged that long, and a daily lifecycle rule deletes it after that. A locked policy can
#              only grow: a larger LOG_DAYS extends it, a smaller one keeps it.
#   MIRROR     another repository that holds the release image by the same digest, such as
#              myregistry.azurecr.io/vault-node (copy it with `crane copy` or rebuild it with ko)
#   REGISTRY_USER, REGISTRY_TOKEN   pull credentials when the image is private
#
# Needs: az, gh, openssl, python3.
set -euo pipefail

version=${1:?usage: deploy.sh VERSION kr|jp}
region=${2:?usage: deploy.sh VERSION kr|jp}
group=${GROUP:?set GROUP}
storage=${STORAGE:?set STORAGE}
prefix=${PREFIX:-vault-node}
nodes=${NODES:-2}
state=${STATE:-$HOME/.vault-node/$group}
here=$(cd "$(dirname "$0")/.." && pwd)
repo=${REPO:-channel-io/chx-vault-node}

mkdir -p "$state" && chmod 700 "$state"
work=$(mktemp -d) && trap 'rm -rf "$work"' EXIT
say() { printf '\n== %s\n' "$*"; }

say "release $version"
gh release download "$version" -R "$repo" -p release.json -p release.json.sigstore.json -D "$work"
"$here/deploy/verify-release.sh" "$version" "$work"
read -r image skr location policy hostdata < <(python3 - "$work/release.json" "$region" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
g = r["regions"][sys.argv[2]]
print(r["image"], r["skr"], g["location"], g["ccePolicy"], g["hostdata"])
PY
)
if [ -n "${MIRROR:-}" ]; then
  # Pull the same image from another registry. The digest must stay the release's.
  image=$MIRROR@${image#*@}
fi
echo "image $image"
echo "policy hash $hostdata"

say "log $storage"
az storage account show -n "$storage" -g "$group" -o none 2>/dev/null ||
  az storage account create -n "$storage" -g "$group" -l "$location" --sku Standard_ZRS --kind StorageV2 \
    --https-only true --min-tls-version TLS1_2 --allow-blob-public-access false -o none
key=$(az storage account keys list -n "$storage" -g "$group" --query '[0].value' -o tsv)
az storage container create -n vault-log --account-name "$storage" --account-key "$key" -o none
# Time-based retention: entries can be created, never changed or deleted for LOG_DAYS days.
log_days=${LOG_DAYS:-30}
# The app treats a missing entry younger than 30 days as withheld, so entries must live at least that long.
[[ $log_days =~ ^[1-9][0-9]*$ ]] && [ "$log_days" -ge 30 ] || { echo "LOG_DAYS must be a number of days, 30 or more" >&2; exit 1; }
policy=$(az storage container immutability-policy show -c vault-log --account-name "$storage" -g "$group" -o json 2>/dev/null || true)
# "-" stands for an empty field, so read never shifts the fields.
read -r policy_state policy_days policy_etag < <(python3 - "$policy" <<'PY'
import json, sys
p = json.loads(sys.argv[1] or "null") or {}
print(p.get("state") or "-", p.get("immutabilityPeriodSinceCreationInDays") or 0, p.get("etag") or "-")
PY
)
case $policy_state in
  -)
    az storage container immutability-policy create -c vault-log --account-name "$storage" -g "$group" --period "$log_days" -o none
    policy_state=Unlocked ;;
  Unlocked)
    if [ "$policy_days" != "$log_days" ]; then
      az storage container immutability-policy create -c vault-log --account-name "$storage" -g "$group" --period "$log_days" --if-match "$policy_etag" -o none
    fi ;;
  Locked)
    if [ "$policy_days" -lt "$log_days" ]; then
      az storage container immutability-policy extend -c vault-log --account-name "$storage" -g "$group" --period "$log_days" --if-match "$policy_etag" -o none
    elif [ "$policy_days" -gt "$log_days" ]; then
      echo "log retention is locked at $policy_days days and cannot shrink; keeping it" >&2
      log_days=$policy_days
    fi ;;
  *)
    echo "unknown log retention policy state: $policy_state" >&2
    exit 1 ;;
esac
# Retention only forbids deleting an entry early. This rule deletes it once retention ended. The rule
# runs once a day, so an entry stays up to about a day longer. Other rules of the account are kept.
lifecycle=$(az storage account management-policy show --account-name "$storage" -g "$group" --query policy -o json 2>/dev/null || true)
lifecycle=$(python3 - "$log_days" "$lifecycle" <<'PY'
import json, sys
days = int(sys.argv[1])
policy = json.loads(sys.argv[2] or "null") or {}
rules = [r for r in policy.get("rules") or [] if r.get("name") != "vault-log-expiry"]
rules.append({"enabled": True, "name": "vault-log-expiry", "type": "Lifecycle", "definition": {
    "filters": {"blobTypes": ["blockBlob"], "prefixMatch": ["vault-log/"]},
    "actions": {"baseBlob": {"delete": {"daysAfterCreationGreaterThan": days}}}}})
print(json.dumps({"rules": rules}))
PY
)
az storage account management-policy create --account-name "$storage" -g "$group" --policy "$lifecycle" -o none
if [ "${LOCK_LOG:-}" = 1 ] && [ "$policy_state" != Locked ]; then
  etag=$(az storage container immutability-policy show -c vault-log --account-name "$storage" -g "$group" --query etag -o tsv)
  az storage container immutability-policy lock -c vault-log --account-name "$storage" -g "$group" --if-match "$etag" -o none
  policy_state=Locked
fi
echo "retention policy: $policy_state, $log_days days; older entries are deleted daily"
expiry=$(date -u -v+1y +%Y-%m-%dT%H:%MZ 2>/dev/null || date -u -d '+1 year' +%Y-%m-%dT%H:%MZ)
node_sas=$(az storage container generate-sas -n vault-log --account-name "$storage" --account-key "$key" --permissions c --https-only --expiry "$expiry" -o tsv)
server_sas=$(az storage container generate-sas -n vault-log --account-name "$storage" --account-key "$key" --permissions rl --https-only --expiry "$expiry" -o tsv)
log_url=https://$storage.blob.core.windows.net/vault-log
umask 077
echo "$log_url?$server_sas" >"$state/$region-server-log-url"

say "TLS CA and token"
if [ ! -f "$state/ca.key" ]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1825 -subj "/CN=vault node CA" \
    -keyout "$state/ca.key" -out "$state/ca.crt" 2>/dev/null
fi
[ -f "$state/token" ] || openssl rand -hex 32 >"$state/token"

registry_args=() registry_params=()
if [ -n "${REGISTRY_TOKEN:-}" ]; then
  registry_args=(--registry "${image%%/*}" --registry-user "${REGISTRY_USER:?set REGISTRY_USER}")
  registry_params=(registryPassword="$REGISTRY_TOKEN")
fi

endpoints=()
for i in $(seq 1 "$nodes"); do
  name=$prefix-$region-$i
  fqdn=$name.$location.azurecontainer.io
  say "node $name"
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=vault node" \
    -keyout "$work/tls.key" -out "$work/tls.csr" 2>/dev/null
  printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\n' "$fqdn" >"$work/ext"
  openssl x509 -req -in "$work/tls.csr" -CA "$state/ca.crt" -CAkey "$state/ca.key" -CAcreateserial -days 825 \
    -extfile "$work/ext" -out "$work/tls.crt" 2>/dev/null

  python3 "$here/policy/template.py" template --region "$region" --image "$image" --skr "$skr" --name "$name" \
    --policy "$policy" ${registry_args[@]+"${registry_args[@]}"} >"$work/template.json"
  got=$(python3 "$here/policy/template.py" hostdata "$work/template.json")
  [ "$got" = "$hostdata" ] || { echo "policy hash $got is not the release's $hostdata" >&2; exit 1; }
  az deployment group create -g "$group" -n "$name-$version" --template-file "$work/template.json" -o none --parameters \
    token="$(cat "$state/token")" logUrl="$log_url?$node_sas" tlsCert="$(cat "$work/tls.crt")" \
    tlsKey="$(cat "$work/tls.key")" ${registry_params[@]+"${registry_params[@]}"}
  endpoints+=("https://$fqdn:8443")
done

say "server settings"
echo "nodes:        $(IFS=,; echo "${endpoints[*]}")"
echo "policy hash:  $hostdata"
echo "log read URL: in $state/$region-server-log-url"
echo "bearer token: in $state/token"
echo "node CA:      in $state/ca.crt"
