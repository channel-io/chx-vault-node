// Package vaultcrypto holds the HPKE suite and the info and AAD formats every Vault party uses:
// the app, the browser worker, the Vault node and the tests. The server itself never opens a value.
//
// The suite is HPKE base mode with DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and AES-256-GCM (RFC 9180).
// Every info and AAD part is followed by a 0x00 byte.
package vaultcrypto

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/sha256"
	"errors"
	"strconv"
)

// Info labels. Each binds a ciphertext to one use.
const (
	VaultLabel   = "chx-vault-v1"
	ItemLabel    = "chx-item-v1"
	ReleaseLabel = "chx-release-v1"
	GrantLabel   = "chx-grant-v1"
	LogLabel     = "chx-log-v1"
)

// Signature labels. Each binds a node signature to one kind of message.
const (
	ChallengeLabel = "chx-challenge-v1"
	AcceptLabel    = "chx-accept-v1"
	RevokeLabel    = "chx-revoke-v1"
)

// ErrOpen hides why a ciphertext did not open.
var ErrOpen = errors.New("vault ciphertext did not open")

func join(parts ...string) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
		out = append(out, 0)
	}
	return out
}

// VaultKey derives VSK from the master key: HKDF-SHA256 with an empty salt and the info
// "chx-vault-v1", account, key version. Only the app runs it; it is here as the reference.
func VaultKey(masterKey []byte, accountID string, keyVersion int64) (*ecdh.PrivateKey, error) {
	raw, err := hkdf.Key(sha256.New, masterKey, nil, string(join(VaultLabel, accountID, strconv.FormatInt(keyVersion, 10))), 32)
	if err != nil {
		return nil, err
	}
	return ecdh.X25519().NewPrivateKey(raw)
}

// ItemInfo and ItemAAD bind a saved login to its account, item, domain and version.
func ItemInfo(accountID, itemKey string) []byte { return join(ItemLabel, accountID, itemKey) }
func ItemAAD(accountID, itemKey, domain string, version int64) []byte {
	return join(accountID, itemKey, domain, strconv.FormatInt(version, 10))
}

// ReleaseInfo and ReleaseAAD bind a released login to the page origin the browser worker fills.
func ReleaseInfo(accountID string) []byte                 { return join(ReleaseLabel, accountID) }
func ReleaseAAD(accountID, itemKey, origin string) []byte { return join(accountID, itemKey, origin) }

// GrantInfo and GrantAAD bind a grant envelope to one node and one account.
func GrantInfo(nodeID string) []byte   { return join(GrantLabel, nodeID) }
func GrantAAD(accountID string) []byte { return join(accountID) }

// LogInfo and LogAAD bind a log entry to its account, node and position.
func LogInfo(accountID, nodeID string) []byte { return join(LogLabel, accountID, nodeID) }
func LogAAD(seq int64, prevHash []byte) []byte {
	return append(join(strconv.FormatInt(seq, 10)), prevHash...)
}

// ChallengeMessage is what a node signs when it issues a challenge for the app's nonce.
func ChallengeMessage(nodeID string, challenge, nonce []byte) []byte {
	return append(append(join(ChallengeLabel, nodeID), challenge...), nonce...)
}

// AcceptMessage is what a node signs when it keeps a grant. notAfter is in Unix milliseconds.
func AcceptMessage(nodeID, accountID, grantID string, keyVersion, notAfterUnixMilli int64) []byte {
	return join(AcceptLabel, nodeID, accountID, grantID, strconv.FormatInt(keyVersion, 10), strconv.FormatInt(notAfterUnixMilli, 10))
}

// RevokeMessage is what a node signs as a revoke receipt: it no longer holds grantID for the account.
func RevokeMessage(nodeID, accountID, grantID string) []byte {
	return join(RevokeLabel, nodeID, accountID, grantID)
}

// LogMessage is what a node signs for a log entry: the label, account, node and seq, then prevHash,
// enc and ct. The next entry's prevHash is SHA-256(LogMessage ‖ sig).
func LogMessage(accountID, nodeID string, seq int64, prevHash, enc, ct []byte) []byte {
	msg := join(LogLabel, accountID, nodeID, strconv.FormatInt(seq, 10))
	return append(append(append(msg, prevHash...), enc...), ct...)
}

// Seal seals plaintext to the X25519 public key.
func Seal(publicKey, info, aad, plaintext []byte) (enc, ct []byte, err error) {
	pk, err := ecdh.X25519().NewPublicKey(publicKey)
	if err != nil {
		return nil, nil, err
	}
	recipient, err := hpke.NewDHKEMPublicKey(pk)
	if err != nil {
		return nil, nil, err
	}
	enc, sender, err := hpke.NewSender(recipient, hpke.HKDFSHA256(), hpke.AES256GCM(), info)
	if err != nil {
		return nil, nil, err
	}
	ct, err = sender.Seal(aad, plaintext)
	return enc, ct, err
}

// Open opens a ciphertext sealed to the private key.
func Open(privateKey *ecdh.PrivateKey, enc, info, aad, ct []byte) ([]byte, error) {
	k, err := hpke.NewDHKEMPrivateKey(privateKey)
	if err != nil {
		return nil, ErrOpen
	}
	r, err := hpke.NewRecipient(enc, k, hpke.HKDFSHA256(), hpke.AES256GCM(), info)
	if err != nil {
		return nil, ErrOpen
	}
	plain, err := r.Open(aad, ct)
	if err != nil {
		return nil, ErrOpen
	}
	return plain, nil
}
