package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/channel-io/chx-vault-node/vaultcrypto"
)

// The vectors let another implementation (the app) check that it writes the same bytes as the node.
// `go test ./cmd/vaultnode -run TestVectors -update` writes them again. Without -update the test checks
// that the file still matches this source: deterministic parts must be equal, sealed parts must open.
var update = flag.Bool("update", false, "write testdata/vectors.json")

const vectorsPath = "../../testdata/vectors.json"

type vectors struct {
	Note       string           `json:"note"`
	VaultKey   vaultKeyVector   `json:"vaultKey"`
	Bindings   []bindingVector  `json:"bindings"`
	Sealed     []sealedVector   `json:"sealed"`
	Signatures signatureVectors `json:"signatures"`
	Log        logVector        `json:"log"`
}

type vaultKeyVector struct {
	MasterKey  string `json:"masterKey"`
	AccountID  string `json:"accountId"`
	KeyVersion int64  `json:"keyVersion"`
	VSK        string `json:"vsk"`
	VPK        string `json:"vpk"`
}

type bindingVector struct {
	Use    string            `json:"use"`
	Inputs map[string]string `json:"inputs"`
	Info   string            `json:"info"`
	AAD    string            `json:"aad"`
}

type sealedVector struct {
	Use        string `json:"use"`
	PrivateKey string `json:"privateKey"`
	Info       string `json:"info"`
	AAD        string `json:"aad"`
	Enc        string `json:"enc"`
	Ct         string `json:"ct"`
	Plaintext  string `json:"plaintext"`
}

type signatureVectors struct {
	Seed      string            `json:"seed"`
	PublicKey string            `json:"publicKey"`
	Cases     []signatureVector `json:"cases"`
}

type signatureVector struct {
	Use     string            `json:"use"`
	Inputs  map[string]string `json:"inputs"`
	Message string            `json:"message"`
	Sig     string            `json:"sig"`
}

type logVector struct {
	AccountID    string `json:"accountId"`
	NodeID       string `json:"nodeId"`
	Seq          int64  `json:"seq"`
	PrevHash     string `json:"prevHash"`
	Enc          string `json:"enc"`
	Ct           string `json:"ct"`
	Message      string `json:"message"`
	Sig          string `json:"sig"`
	NextPrevHash string `json:"nextPrevHash"`
	Event        string `json:"event"`
}

var (
	vecAccount  = "acct-1"
	vecNode     = "n-0011223344556677"
	vecItemKey  = "site-1"
	vecDomain   = "example.com"
	vecOrigin   = "https://login.example.com"
	vecGrant    = "g-1"
	vecNotAfter = time.UnixMilli(1767225600000).UTC()
)

func fill(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

func h(b []byte) string { return hex.EncodeToString(b) }

func unh(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	return b
}

func bindings() []bindingVector {
	return []bindingVector{
		{Use: "item", Inputs: map[string]string{"accountId": vecAccount, "itemKey": vecItemKey, "domain": vecDomain, "version": "3"},
			Info: h(vaultcrypto.ItemInfo(vecAccount, vecItemKey)), AAD: h(vaultcrypto.ItemAAD(vecAccount, vecItemKey, vecDomain, 3))},
		{Use: "grant", Inputs: map[string]string{"nodeId": vecNode, "accountId": vecAccount},
			Info: h(vaultcrypto.GrantInfo(vecNode)), AAD: h(vaultcrypto.GrantAAD(vecAccount))},
		{Use: "release", Inputs: map[string]string{"accountId": vecAccount, "itemKey": vecItemKey, "origin": vecOrigin},
			Info: h(vaultcrypto.ReleaseInfo(vecAccount)), AAD: h(vaultcrypto.ReleaseAAD(vecAccount, vecItemKey, vecOrigin))},
		{Use: "log", Inputs: map[string]string{"accountId": vecAccount, "nodeId": vecNode, "seq": "1", "prevHash": h(make([]byte, 32))},
			Info: h(vaultcrypto.LogInfo(vecAccount, vecNode)), AAD: h(vaultcrypto.LogAAD(1, make([]byte, 32)))},
	}
}

func signatures(sign ed25519.PrivateKey) []signatureVector {
	challenge, nonce := fill(0x0c), fill(0x0d)
	cases := []signatureVector{
		{Use: "challenge", Inputs: map[string]string{"nodeId": vecNode, "challenge": h(challenge), "nonce": h(nonce)},
			Message: h(vaultcrypto.ChallengeMessage(vecNode, challenge, nonce))},
		{Use: "accept", Inputs: map[string]string{"nodeId": vecNode, "accountId": vecAccount, "grantId": vecGrant, "keyVersion": "1", "notAfterUnixMilli": "1767225600000"},
			Message: h(vaultcrypto.AcceptMessage(vecNode, vecAccount, vecGrant, 1, vecNotAfter.UnixMilli()))},
		{Use: "revoke", Inputs: map[string]string{"nodeId": vecNode, "accountId": vecAccount, "grantId": vecGrant},
			Message: h(vaultcrypto.RevokeMessage(vecNode, vecAccount, vecGrant))},
	}
	for i := range cases {
		msg, _ := hex.DecodeString(cases[i].Message)
		cases[i].Sig = h(ed25519.Sign(sign, msg))
	}
	return cases
}

func generate(t *testing.T) vectors {
	t.Helper()
	vsk, err := vaultcrypto.VaultKey(fill(0x01), vecAccount, 1)
	require.NoError(t, err)
	nodeSeal, err := ecdh.X25519().NewPrivateKey(fill(0x02))
	require.NoError(t, err)
	worker, err := ecdh.X25519().NewPrivateKey(fill(0x03))
	require.NoError(t, err)
	sign := ed25519.NewKeyFromSeed(fill(0x04))

	seal := func(use string, key *ecdh.PrivateKey, info, aad, plain []byte) sealedVector {
		enc, ct, err := vaultcrypto.Seal(key.PublicKey().Bytes(), info, aad, plain)
		require.NoError(t, err)
		return sealedVector{Use: use, PrivateKey: h(key.Bytes()), Info: h(info), AAD: h(aad), Enc: h(enc), Ct: h(ct), Plaintext: string(plain)}
	}
	login := []byte(`{"username":"u","password":"p"}`)
	grant, err := json.Marshal(grantPlain{AccountID: vecAccount, KeyVersion: 1, VSK: vsk.Bytes(), Challenge: fill(0x0c), NotAfter: vecNotAfter})
	require.NoError(t, err)

	event := []byte(`{"kind":"grant_accepted","grantId":"g-1","keyVersion":1,"at":"2026-01-01T00:00:00Z"}`)
	prev := make([]byte, 32)
	enc, ct, err := vaultcrypto.Seal(vsk.PublicKey().Bytes(), vaultcrypto.LogInfo(vecAccount, vecNode), vaultcrypto.LogAAD(1, prev), event)
	require.NoError(t, err)
	msg := vaultcrypto.LogMessage(vecAccount, vecNode, 1, prev, enc, ct)
	sig := ed25519.Sign(sign, msg)
	next := sha256.Sum256(append(append([]byte{}, msg...), sig...))

	return vectors{
		Note: "Test vectors for the Vault protocol (docs/protocol.md). Byte values are hex. Seeds are fixed test values, never real keys.",
		VaultKey: vaultKeyVector{MasterKey: h(fill(0x01)), AccountID: vecAccount, KeyVersion: 1,
			VSK: h(vsk.Bytes()), VPK: h(vsk.PublicKey().Bytes())},
		Bindings: bindings(),
		Sealed: []sealedVector{
			seal("item", vsk, vaultcrypto.ItemInfo(vecAccount, vecItemKey), vaultcrypto.ItemAAD(vecAccount, vecItemKey, vecDomain, 3), login),
			seal("grant", nodeSeal, vaultcrypto.GrantInfo(vecNode), vaultcrypto.GrantAAD(vecAccount), grant),
			seal("release", worker, vaultcrypto.ReleaseInfo(vecAccount), vaultcrypto.ReleaseAAD(vecAccount, vecItemKey, vecOrigin), login),
		},
		Signatures: signatureVectors{Seed: h(fill(0x04)), PublicKey: h(sign.Public().(ed25519.PublicKey)), Cases: signatures(sign)},
		Log: logVector{AccountID: vecAccount, NodeID: vecNode, Seq: 1, PrevHash: h(prev), Enc: h(enc), Ct: h(ct),
			Message: h(msg), Sig: h(sig), NextPrevHash: h(next[:]), Event: string(event)},
	}
}

func TestVectors(t *testing.T) {
	if *update {
		raw, err := json.MarshalIndent(generate(t), "", "  ")
		require.NoError(t, err)
		require.NoError(t, os.MkdirAll("../../testdata", 0o755))
		require.NoError(t, os.WriteFile(vectorsPath, append(raw, '\n'), 0o644))
	}
	raw, err := os.ReadFile(vectorsPath)
	require.NoError(t, err)
	var v vectors
	require.NoError(t, json.Unmarshal(raw, &v))

	vsk, err := vaultcrypto.VaultKey(unh(t, v.VaultKey.MasterKey), v.VaultKey.AccountID, v.VaultKey.KeyVersion)
	require.NoError(t, err)
	require.Equal(t, v.VaultKey.VSK, h(vsk.Bytes()))
	require.Equal(t, v.VaultKey.VPK, h(vsk.PublicKey().Bytes()))

	require.Equal(t, bindings(), v.Bindings)

	for _, s := range v.Sealed {
		key, err := ecdh.X25519().NewPrivateKey(unh(t, s.PrivateKey))
		require.NoError(t, err)
		plain, err := vaultcrypto.Open(key, unh(t, s.Enc), unh(t, s.Info), unh(t, s.AAD), unh(t, s.Ct))
		require.NoError(t, err, s.Use)
		require.Equal(t, s.Plaintext, string(plain), s.Use)
	}

	sign := ed25519.NewKeyFromSeed(unh(t, v.Signatures.Seed))
	require.Equal(t, v.Signatures.PublicKey, h(sign.Public().(ed25519.PublicKey)))
	require.Equal(t, signatures(sign), v.Signatures.Cases)

	l := v.Log
	msg := vaultcrypto.LogMessage(l.AccountID, l.NodeID, l.Seq, unh(t, l.PrevHash), unh(t, l.Enc), unh(t, l.Ct))
	require.Equal(t, l.Message, h(msg))
	require.True(t, ed25519.Verify(sign.Public().(ed25519.PublicKey), msg, unh(t, l.Sig)))
	next := sha256.Sum256(append(msg, unh(t, l.Sig)...))
	require.Equal(t, l.NextPrevHash, h(next[:]))
	event, err := vaultcrypto.Open(vsk, unh(t, l.Enc), vaultcrypto.LogInfo(l.AccountID, l.NodeID), vaultcrypto.LogAAD(l.Seq, unh(t, l.PrevHash)), unh(t, l.Ct))
	require.NoError(t, err)
	require.Equal(t, l.Event, string(event))
}
