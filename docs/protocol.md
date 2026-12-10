# The Vault node protocol

The Vault node opens a user's saved logins for the time the user allows, and for nothing else. This
document describes what the node does, what it guarantees, and what it does not.

## Parties

| Party | What it holds | Trusted by the node |
|---|---|---|
| The app | The master key (`MK`) and the keys derived from it | It is the user. The node takes grants only in envelopes the app sealed |
| The server | Sealed items, the public key `VPK`, the node addresses | No. It carries bytes between the app, the node and the browser worker |
| The Vault node | The node keys, and `VSK` while a grant is in force | - |
| The browser worker | A one-use key for each value it types into a page | No. See "What the node does not guarantee" |
| The log store | Log entries, which nobody can change or delete for 30 days and which are deleted after that | It keeps what the node wrote. It cannot read or forge entries |

The operator runs the server, the browser worker and the infrastructure. The operator cannot see
inside the node.

## Keys

| Key | How it is made | Where it is |
|---|---|---|
| `MK` | 32 random bytes | The user's devices |
| `VSK` | X25519 private key: HKDF-SHA256 with `MK` as the secret, an empty salt and the info `"chx-vault-v1"`, account, key version; 32 bytes (`vaultcrypto.VaultKey`) | The user's devices. The node's memory while a grant is in force |
| `VPK` | The public key of `VSK` | The server and the app |
| Node seal key | X25519 key pair the node makes at boot | Node memory only. The public key is in the attestation |
| Node sign key | Ed25519 key pair the node makes at boot | Node memory only. The public key is in the attestation |
| Worker key (`sealTo`) | X25519 key pair the browser worker makes for each value | Worker memory |

The node writes no key to disk. A restart makes a new node with new keys and no grants.

## Encryption

`testdata/vectors.json` holds test vectors for every format below: the derivation of `VSK`, each
`info` and AAD, a sealed value of each use, each signed message and a log entry. Another
implementation can check itself against them.

Every sealed value uses HPKE base mode (RFC 9180) with DHKEM(X25519, HKDF-SHA256), HKDF-SHA256
and AES-256-GCM. `vaultcrypto` implements it. Every part of an `info` or an AAD is followed by one
`0x00` byte.

| Use | Sealed to | `info` | AAD |
|---|---|---|---|
| A saved login | `VPK` | `"chx-item-v1"`, account, item key | account, item key, domain, version |
| A grant envelope | Node seal key | `"chx-grant-v1"`, node ID | account |
| A released login | Worker key | `"chx-release-v1"`, account | account, item key, origin |
| A log entry | `VPK` | `"chx-log-v1"`, account, node ID | seq, then the 32-byte `prevHash` |

So a ciphertext opens only for the account, item, domain, node or position it was made for.

## Attestation

The node runs in an Azure Container Instances confidential container (AMD SEV-SNP). Its container
policy (CCE policy) pins the image layers, the command and the environment, and has no `exec` rule.
Nobody can start a process inside the container.

For an attestation, the node asks the attestation sidecar for a Microsoft Azure Attestation (MAA)
token whose runtime data is this JSON:

```json
{ "nonce": "<base64, 32 bytes>", "sealKey": "<base64, 32 bytes>", "signKey": "<base64, 32 bytes>" }
```

The app takes a node only when all of these hold:

1. The token signature verifies with a signing key of the region's MAA endpoint, the token comes
   from that endpoint (`iss`), and it is valid now.
2. `x-ms-attestation-type` is `sevsnpvm`, `x-ms-compliance-status` is `azure-compliant-uvm` and
   `x-ms-sevsnpvm-is-debuggable` is `false`.
3. `x-ms-sevsnpvm-hostdata`, the SHA-256 of the CCE policy, is the policy hash of a release of this
   repository ([release.md](release.md)).
4. `x-ms-runtime` holds the nonce the app sent, and the two node public keys.
5. The challenge signature verifies with that sign key.

The policy hash includes the environment, which names the MAA endpoint of the region. So each
region of a release has its own policy hash.

The package `attestation` makes these checks, and the command `vaultverify` runs them against a node:

```sh
VAULT_NODE_TOKEN=... go run ./cmd/vaultverify -maa sharedkrc.krc.attest.azure.net -hostdata <hash> -url https://<node>:8443 -ca ca.crt
```

## API

The server calls the node over HTTPS (TLS 1.3) with a bearer token. All calls are `POST` with a JSON
body of at most 64 KiB. The token only keeps strangers out. The node decides by envelopes and keys,
not by who calls.

### `/v1/attestation`

Request: `{ "nonce": base64 }`, 32 bytes.

The node returns its ID, an MAA token for the nonce, and a new single-use challenge of 32 bytes. It
signs `"chx-challenge-v1" 0x00 ‖ nodeId 0x00 ‖ challenge ‖ nonce` with its sign key. A challenge is
valid for 5 minutes. The node holds at most 4,096 open challenges and answers `busy` beyond that.

### `/v1/grant`

Request: `{ accountId, grantId, enc, ct }`. The app sealed `ct` to the node seal key. Its plaintext is:

```json
{ "accountId": "a1", "keyVersion": 1, "vsk": "<base64, 32 bytes>", "challenge": "<base64>", "notAfter": "RFC 3339 time" }
```

The node accepts the grant when:

- the envelope opens, and its `accountId` equals the request's,
- `vsk` is 32 bytes and `keyVersion` is at least 1,
- `notAfter` is in the future and at most 7 days away,
- the challenge was issued by this node less than 5 minutes ago and was not used before (a challenge
  is spent on first use, even when the grant then fails),
- the challenge was issued after the last revoke of that account.

The node then writes `grant_accepted` to the log. Only after the log store confirms the write does it
keep `vsk`, replacing any earlier grant of the account. It answers `{ nodeId, notAfter, keyVersion, sig }`,
where `sig` is the node's signature over
`"chx-accept-v1" 0x00 ‖ nodeId 0x00 ‖ accountId 0x00 ‖ grantId 0x00 ‖ keyVersion 0x00 ‖ notAfter 0x00`,
with `notAfter` in Unix milliseconds. With it the app knows which nodes hold the key without trusting
the server. The app still treats every node it sent an envelope to as holding the key until
`notAfter`, unless that node signed a revoke receipt for the grant: the server can withhold an answer.

### `/v1/revoke`

Request: `{ accountId, grantId }`.

- When `grantId` is empty or names the grant the node holds, the node writes `grant_revoked`, erases
  `vsk`, and refuses later grants whose challenge it issued before this revoke. It erases the key even
  when the log write fails.
- When `grantId` names another grant, the node changes nothing. A late revoke of an old grant does
  not end a newer one.

Both cases answer `{ nodeId, sig }`, where `sig` is the node's signature over
`"chx-revoke-v1" 0x00 ‖ nodeId 0x00 ‖ accountId 0x00 ‖ grantId 0x00`.

### `/v1/release`

Request:

```json
{
  "accountId": "a1",
  "item": { "itemKey": "k1", "domain": "example.com", "version": 3, "keyVersion": 1, "enc": "base64", "ciphertext": "base64" },
  "origin": "https://login.example.com",
  "sealTo": "<base64, 32 bytes>",
  "runId": "run1",
  "initiatedBy": "user"
}
```

The node releases the item when:

- `origin` is a bare `https` origin whose host is `domain` or a subdomain of it,
- the account has a grant in force with the item's `keyVersion`,
- the item opens with `vsk` under its `info` and AAD,
- `initiatedBy` is `user` or `routine`.

The node writes `item_released` to the log. Only after the log store confirms the write does it seal
the value to `sealTo` and answer `{ enc, ct, seq }`.

### Expiry

On every call for an account, and every 30 seconds, the node ends grants past `notAfter`: it writes
`grant_expired` and erases `vsk`.

### Errors

| Name | Status | When |
|---|---|---|
| `bad_request` | 400 | The body is malformed |
| `bad_envelope` | 400 | The grant envelope does not open or its values are out of range |
| `bad_challenge` | 400 | The challenge is unknown, used, expired or older than the last revoke |
| `unauthorized` | 401 | The bearer token is wrong |
| `not_allowed` | 403 | The origin, key version or item does not match |
| `no_grant` | 409 | The account has no grant in force |
| `busy` | 503 | Too many open challenges |
| `log_unavailable` | 503 | The log store did not confirm the write. Nothing was granted or released |

## The log

The node writes every entry to the region's Azure Blob container, under
`{accountId}/{nodeId}/{seq}` with `seq` as 20 decimal digits. The container has a time-based
retention policy of 30 days, so nobody, including the operator, can change or delete an entry in
that time. A production deployment locks the policy, so it cannot be shortened or removed later.
A lifecycle rule of the storage account deletes an entry once it is more than 30 days old. The rule
runs once a day, so an entry can stay up to about a day longer. The log keeps the last 30 days of
uses. The node writes with `If-None-Match: *`, so a name is written once.

An entry is this JSON:

```json
{ "prevHash": "base64", "enc": "base64", "ct": "base64", "sig": "base64" }
```

- `ct` is the event sealed to `VPK`. Only the user can read it. The event is
  `{ kind, grantId, keyVersion, itemKey, domain, origin, runId, initiatedBy, at, prevAt }`.
- `prevAt` is the `at` of the entry before it on the same node, also when that entry's write failed.
  The first entry has no `prevAt`. It is sealed and signed with the rest of the event.
- `sig` is the node's signature over
  `"chx-log-v1" 0x00 ‖ accountId 0x00 ‖ nodeId 0x00 ‖ seq 0x00 ‖ prevHash ‖ enc ‖ ct`.
- The next entry's `prevHash` is the SHA-256 of that signed message followed by `sig`. The first
  entry's `prevHash` is 32 zero bytes.
- `seq` starts at 1 for each account on each node and moves on even when a write fails.

The app reads the entries of its account, verifies each signature with the node's attested sign key,
follows the chain, and shows the user every use of the key in the last 30 days. Older entries are
deleted, so for each node the app starts the chain at the first entry it finds:

- If that entry's `seq` is 1, its `prevHash` is 32 zero bytes and it has no `prevAt`.
- Otherwise, when its `prevAt` is more than 30 days old, the entries before it were deleted after
  their retention ended.
- When its `prevAt` is younger, an entry that nobody could delete yet is missing: the server withheld
  it, or the node failed to write it. The app shows it as a gap, like a gap in `seq`.

## What the node guarantees

- **Saved logins stay sealed.** The server stores only ciphertexts under `VPK`. Without `VSK` nobody
  can open them, including the operator.
- **`VSK` reaches only an attested node.** The app seals the grant to a seal key that an MAA token
  binds to a policy hash of this repository's release.
- **A grant ends on time.** The node erases `vsk` at `notAfter` (at most 7 days) and on revoke. A
  grant whose challenge predates a revoke is refused, so a sealed grant cannot be replayed after it.
- **A value leaves for one site only.** The node releases an item only for an origin of its domain.
- **Every grant and every release is logged first.** The node keeps a key or hands a value out only
  after the log store confirmed the entry. For 30 days the operator cannot remove the entry, and the
  server cannot hide it from the app without leaving a gap, except at the tail of the log.

## What the node does not guarantee

| Limit | What it means |
|---|---|
| The value after release | The node seals a released value to `sealTo`, which the caller names. The node cannot tell whether that key belongs to an honest browser worker. From release on, the value is outside the node's protection. What remains is the log entry of that release |
| The origin of a release | The node checks the origin against the item's domain, but the origin is what the caller states. The node does not know which page a browser is on |
| Requests during a grant | While a grant is in force, the node cannot tell a request the user made from one the operator made. Every release is in the log, so the app can show it |
| Restarts | A restart erases every grant. The user grants again |
| The node's clock | `notAfter` and challenge lifetimes use the node's clock, which comes from the platform |
| Revoke and expiry entries | The node erases the key even when it cannot log `grant_revoked` or `grant_expired`. The missing entry shows as a gap in `seq` |
| The tail of the log | The server carries the log to the app. It can withhold the latest entries. It cannot change or forge them |
| The secret volume | The bearer token, the TLS key and the log store address come from a volume the policy does not pin. The operator sees them. The node relies on none of them for what it guarantees |
| The app | The app holds `MK` and verifies the node. The node assumes the app is honest |
| The platform | The guarantees rest on AMD SEV-SNP, the ACI confidential container policy enforcement and Microsoft Azure Attestation |
| Side channels | The size and timing of responses |
| FIPS | X25519 is not an approved key agreement under FIPS 140-3 |
