// Package attestation verifies a Vault node's attestation the way the app does (docs/protocol.md,
// "Attestation"). It is the reference for the app and the core of the vaultverify command.
package attestation

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/channel-io/chx-vault-node/vaultcrypto"
)

// Options says what a valid token must show.
type Options struct {
	// Issuer is the MAA endpoint the token must come from, such as https://sharedkrc.krc.attest.azure.net.
	Issuer string
	// Hostdata lists the accepted CCE policy hashes (64 hex characters each).
	Hostdata []string
	// Nonce is the 32 bytes the verifier sent with its attestation request.
	Nonce []byte
	// Now is the verification time. Zero means time.Now.
	Now time.Time
}

// Node is what a valid token shows about a node.
type Node struct {
	Hostdata string
	SealKey  []byte // X25519 public key the app seals grants to
	SignKey  ed25519.PublicKey
}

// Keys maps an MAA key ID to its RSA public key.
type Keys map[string]*rsa.PublicKey

// FetchKeys reads the signing keys of an MAA endpoint from {issuer}/certs.
func FetchKeys(ctx context.Context, client *http.Client, issuer string) (Keys, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(issuer, "/")+"/certs", nil)
	if err != nil {
		return nil, err
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("maa certs: status %d", res.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	return ParseKeys(raw)
}

// ParseKeys reads a JWK set whose keys carry their certificate in x5c.
func ParseKeys(raw []byte) (Keys, error) {
	var set struct {
		Keys []struct {
			Kid string   `json:"kid"`
			X5c []string `json:"x5c"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(raw, &set); err != nil {
		return nil, err
	}
	keys := Keys{}
	for _, k := range set.Keys {
		if k.Kid == "" || len(k.X5c) == 0 {
			continue
		}
		der, err := base64.StdEncoding.DecodeString(k.X5c[0])
		if err != nil {
			continue
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			continue
		}
		if pub, ok := cert.PublicKey.(*rsa.PublicKey); ok {
			keys[k.Kid] = pub
		}
	}
	if len(keys) == 0 {
		return nil, errors.New("maa certs: no RSA keys")
	}
	return keys, nil
}

// claims are the MAA claims the app reads.
type claims struct {
	Iss        string          `json:"iss"`
	Exp        int64           `json:"exp"`
	Nbf        int64           `json:"nbf"`
	Type       string          `json:"x-ms-attestation-type"`
	Compliance string          `json:"x-ms-compliance-status"`
	Debuggable *bool           `json:"x-ms-sevsnpvm-is-debuggable"`
	Hostdata   string          `json:"x-ms-sevsnpvm-hostdata"`
	Runtime    json.RawMessage `json:"x-ms-runtime"`
}

// runtimeData is the JSON the node put into its report. It matches cmd/vaultnode.
type runtimeData struct {
	Nonce   []byte `json:"nonce"`
	SealKey []byte `json:"sealKey"`
	SignKey []byte `json:"signKey"`
}

// Verify checks an MAA token and returns the node it shows.
func Verify(token string, keys Keys, o Options) (*Node, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("token: not a JWT")
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := decodePart(parts[0], &header); err != nil {
		return nil, fmt.Errorf("token header: %w", err)
	}
	if header.Alg != "RS256" {
		return nil, fmt.Errorf("token: alg %q", header.Alg)
	}
	key := keys[header.Kid]
	if key == nil {
		return nil, fmt.Errorf("token: unknown key %q", header.Kid)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, errors.New("token: signature encoding")
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], sig); err != nil {
		return nil, errors.New("token: signature does not verify")
	}

	var c claims
	if err := decodePart(parts[1], &c); err != nil {
		return nil, fmt.Errorf("token claims: %w", err)
	}
	now := o.Now
	if now.IsZero() {
		now = time.Now()
	}
	switch {
	case strings.TrimRight(c.Iss, "/") != strings.TrimRight(o.Issuer, "/"):
		return nil, fmt.Errorf("token: issuer %q", c.Iss)
	case now.Unix() >= c.Exp || now.Unix() < c.Nbf:
		return nil, errors.New("token: not valid now")
	case c.Type != "sevsnpvm":
		return nil, fmt.Errorf("token: attestation type %q", c.Type)
	case c.Compliance != "azure-compliant-uvm":
		return nil, fmt.Errorf("token: compliance status %q", c.Compliance)
	case c.Debuggable == nil || *c.Debuggable:
		return nil, errors.New("token: debuggable")
	case !slices.Contains(o.Hostdata, strings.ToLower(c.Hostdata)):
		return nil, fmt.Errorf("token: hostdata %s is not an accepted policy", c.Hostdata)
	}

	var rt runtimeData
	if err := json.Unmarshal(c.Runtime, &rt); err != nil {
		return nil, errors.New("token: runtime data")
	}
	if len(o.Nonce) != 32 || !bytes.Equal(rt.Nonce, o.Nonce) {
		return nil, errors.New("token: nonce does not match")
	}
	if len(rt.SealKey) != 32 || len(rt.SignKey) != ed25519.PublicKeySize {
		return nil, errors.New("token: node keys")
	}
	return &Node{Hostdata: strings.ToLower(c.Hostdata), SealKey: rt.SealKey, SignKey: ed25519.PublicKey(rt.SignKey)}, nil
}

// VerifyChallenge checks the node's signature over its challenge and the verifier's nonce.
func (n *Node) VerifyChallenge(nodeID string, challenge, nonce, sig []byte) error {
	if !ed25519.Verify(n.SignKey, vaultcrypto.ChallengeMessage(nodeID, challenge, nonce), sig) {
		return errors.New("challenge signature does not verify")
	}
	return nil
}

// VerifyAccept checks the node's signed acceptance of a grant.
func (n *Node) VerifyAccept(nodeID, accountID, grantID string, keyVersion int64, notAfter time.Time, sig []byte) error {
	if !ed25519.Verify(n.SignKey, vaultcrypto.AcceptMessage(nodeID, accountID, grantID, keyVersion, notAfter.UnixMilli()), sig) {
		return errors.New("accept signature does not verify")
	}
	return nil
}

// ValidHostdata reports whether s is a policy hash: 64 hex characters.
func ValidHostdata(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == sha256.Size
}

func decodePart(part string, v any) error {
	raw, err := base64.RawURLEncoding.DecodeString(part)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, v)
}
