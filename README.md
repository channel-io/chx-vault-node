# chx-vault-node

The Vault node of CHX. It runs inside an Azure Container Instances confidential container (AMD SEV-SNP) and holds the key that opens a user's saved logins, only for the time the user allows.

- The node makes its keys at boot, in memory. They never leave the node.
- The container policy has no `exec`. Nobody, including the operator, can run a process inside it.
- The app verifies the node's attestation before it hands over a key.
- The node writes every use to an immutable log before it releases a value.

The protocol, and what it does and does not guarantee, is in [docs/protocol.md](docs/protocol.md).
How a release is built, reproduced and deployed is in [docs/release.md](docs/release.md).

## Layout

| Path | What it is |
|---|---|
| `cmd/vaultnode` | The node program |
| `cmd/vaultverify` | Checks a running node's attestation, as the app does |
| `attestation` | The attestation checks, shared by `vaultverify` and the tests |
| `vaultcrypto` | The HPKE suite, the info and AAD formats and the signed messages every party uses |
| `testdata/vectors.json` | Test vectors for other implementations |
| `policy` | The ARM template of a node and the container policy of each region |
| `deploy` | Publishes a release from its signed files, and deploys the nodes of a region from a release |
| `.ko.yaml` | The reproducible image build |

## Test

```sh
go test ./...
```

## License

Apache License 2.0. See [LICENSE](LICENSE).
