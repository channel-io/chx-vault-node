# Releases

A release is a version tag. The workflow `.github/workflows/release.yml` turns it into:

- the node image on GHCR, `ghcr.io/channel-io/chx-vault-node@sha256:…`,
- `release.json`, attached to the GitHub release:

```json
{
  "version": "v0.1.0",
  "commit": "<git commit>",
  "image": "ghcr.io/channel-io/chx-vault-node@sha256:…",
  "skr": "mcr.microsoft.com/aci/skr@sha256:…",
  "regions": {
    "kr": { "location": "koreacentral", "maa": "sharedkrc.krc.attest.azure.net", "hostdata": "<policy hash>", "ccePolicy": "<base64>" },
    "jp": { "location": "japaneast", "maa": "sharedjpe.jpe.attest.azure.net", "hostdata": "<policy hash>", "ccePolicy": "<base64>" }
  }
}
```

`hostdata` is the SHA-256 of the region's container policy. It is what the node's MAA token reports as
`x-ms-sevsnpvm-hostdata`, and what the app accepts (docs/protocol.md, "Attestation"). A region has its
own hash because the policy pins the node's environment, which names the region's MAA endpoint.

## What ties a hash to this source

1. **The image is reproducible.** `.ko.yaml` pins the base image by digest, `go.mod` pins the Go
   toolchain, and ko writes no timestamps. The same commit gives the same image digest on any machine:

   ```sh
   git checkout v0.1.0
   KO_DOCKER_REPO=ghcr.io/channel-io/chx-vault-node go run github.com/google/ko@v0.19.1 build --bare --sbom=none --push=false --tarball=/tmp/node.tar ./cmd/vaultnode
   ```

   The printed digest must equal `image` in `release.json`.

2. **The policy is reproducible.** On Linux, with Docker, az and its confcom extension 2.4.1:

   ```sh
   policy/release.sh v0.1.0 <image from release.json> <skr from release.json> >/tmp/release.json
   ```

   Each region's `hostdata` must equal the one in the published `release.json`.

3. **The release is signed** (once the repository is public). The workflow attests the image and
   `release.json` with a build provenance in the public Sigstore log. The attestation names this
   repository, the workflow and the commit:

   ```sh
   gh attestation verify release.json -R channel-io/chx-vault-node
   ```

## Cutting a release

```sh
git tag -a v0.1.0 -m v0.1.0
git push origin v0.1.0
```

A tag with a `-` (such as `v0.1.0-rc.1`) makes a prerelease.

## Deploying a release

`deploy/deploy.sh` deploys the nodes of one region from a release. It needs no Linux and no confcom: the
policy comes from `release.json`, and the script checks that the template it deploys carries the
release's hash. See the script header for its settings.

```sh
GROUP=<resource group> STORAGE=<storage account> deploy/deploy.sh v0.1.0 kr
```

Check a deployed node against the release:

```sh
VAULT_NODE_TOKEN=... go run ./cmd/vaultverify -maa <region maa> -hostdata <region hostdata> -url https://<node>:8443 -ca <state>/ca.crt
```
