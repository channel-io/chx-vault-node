package attestation

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/channel-io/chx-vault-node/vaultcrypto"
)

const (
	issuer   = "https://maa.example.test"
	hostdata = "aa11bb22cc33dd44ee55ff66778899001122334455667788990011223344aabb"
)

var now = time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)

// fakeMAA signs tokens the way MAA does: RS256 with a key published as a certificate in a JWK set.
type fakeMAA struct {
	key  *rsa.PrivateKey
	cert []byte
}

func newFakeMAA(t *testing.T) *fakeMAA {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: issuer}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	cert, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return &fakeMAA{key: key, cert: cert}
}

func (m *fakeMAA) jwks() []byte {
	raw, _ := json.Marshal(map[string]any{"keys": []map[string]any{{"kid": "k1", "kty": "RSA", "x5c": []string{base64.StdEncoding.EncodeToString(m.cert)}}}})
	return raw
}

func (m *fakeMAA) token(t *testing.T, header, claims map[string]any) string {
	t.Helper()
	part := func(v any) string {
		raw, err := json.Marshal(v)
		require.NoError(t, err)
		return base64.RawURLEncoding.EncodeToString(raw)
	}
	signed := part(header) + "." + part(claims)
	digest := sha256.Sum256([]byte(signed))
	sig, err := rsa.SignPKCS1v15(rand.Reader, m.key, crypto.SHA256, digest[:])
	require.NoError(t, err)
	return signed + "." + base64.RawURLEncoding.EncodeToString(sig)
}

type nodeKeys struct {
	seal []byte
	sign ed25519.PrivateKey
}

func validClaims(nonce []byte, k nodeKeys) map[string]any {
	return map[string]any{
		"iss": issuer, "nbf": now.Add(-time.Minute).Unix(), "exp": now.Add(time.Hour).Unix(),
		"x-ms-attestation-type":       "sevsnpvm",
		"x-ms-compliance-status":      "azure-compliant-uvm",
		"x-ms-sevsnpvm-is-debuggable": false,
		"x-ms-sevsnpvm-hostdata":      hostdata,
		"x-ms-runtime":                map[string]any{"nonce": nonce, "sealKey": k.seal, "signKey": []byte(k.sign.Public().(ed25519.PublicKey))},
	}
}

func TestVerify(t *testing.T) {
	maa := newFakeMAA(t)
	keys, err := ParseKeys(maa.jwks())
	require.NoError(t, err)
	_, sign, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	k := nodeKeys{seal: bytes.Repeat([]byte{9}, 32), sign: sign}
	nonce := bytes.Repeat([]byte{7}, 32)
	opts := Options{Issuer: issuer, Hostdata: []string{hostdata}, Nonce: nonce, Now: now}
	header := map[string]any{"alg": "RS256", "kid": "k1"}

	node, err := Verify(maa.token(t, header, validClaims(nonce, k)), keys, opts)
	require.NoError(t, err)
	require.Equal(t, hostdata, node.Hostdata)
	require.Equal(t, k.seal, node.SealKey)

	challenge := bytes.Repeat([]byte{3}, 32)
	require.NoError(t, node.VerifyChallenge("n1", challenge, nonce, ed25519.Sign(sign, vaultcrypto.ChallengeMessage("n1", challenge, nonce))))
	require.Error(t, node.VerifyChallenge("n2", challenge, nonce, ed25519.Sign(sign, vaultcrypto.ChallengeMessage("n1", challenge, nonce))))
	notAfter := now.Add(72 * time.Hour)
	require.NoError(t, node.VerifyAccept("n1", "a1", "g1", 1, notAfter, ed25519.Sign(sign, vaultcrypto.AcceptMessage("n1", "a1", "g1", 1, notAfter.UnixMilli()))))
	require.Error(t, node.VerifyAccept("n1", "a1", "g1", 1, notAfter.Add(time.Hour), ed25519.Sign(sign, vaultcrypto.AcceptMessage("n1", "a1", "g1", 1, notAfter.UnixMilli()))))

	for _, tc := range []struct {
		name   string
		header map[string]any
		edit   func(map[string]any)
		opts   func(*Options)
		token  func(string) string
		want   string
	}{
		{name: "other issuer", edit: func(c map[string]any) { c["iss"] = "https://evil.test" }, want: "issuer"},
		{name: "expired", opts: func(o *Options) { o.Now = now.Add(2 * time.Hour) }, want: "not valid now"},
		{name: "not yet valid", opts: func(o *Options) { o.Now = now.Add(-time.Hour) }, want: "not valid now"},
		{name: "not SEV-SNP", edit: func(c map[string]any) { c["x-ms-attestation-type"] = "sgx" }, want: "attestation type"},
		{name: "not a compliant UVM", edit: func(c map[string]any) { delete(c, "x-ms-compliance-status") }, want: "compliance"},
		{name: "debuggable", edit: func(c map[string]any) { c["x-ms-sevsnpvm-is-debuggable"] = true }, want: "debuggable"},
		{name: "debuggable missing", edit: func(c map[string]any) { delete(c, "x-ms-sevsnpvm-is-debuggable") }, want: "debuggable"},
		{name: "other policy", edit: func(c map[string]any) { c["x-ms-sevsnpvm-hostdata"] = strings.Repeat("0", 64) }, want: "hostdata"},
		{name: "other nonce", opts: func(o *Options) { o.Nonce = bytes.Repeat([]byte{8}, 32) }, want: "nonce"},
		{name: "no runtime data", edit: func(c map[string]any) { delete(c, "x-ms-runtime") }, want: "runtime"},
		{name: "short seal key", edit: func(c map[string]any) {
			c["x-ms-runtime"] = map[string]any{"nonce": nonce, "sealKey": []byte{1}, "signKey": []byte(sign.Public().(ed25519.PublicKey))}
		}, want: "node keys"},
		{name: "alg none", header: map[string]any{"alg": "none", "kid": "k1"}, want: "alg"},
		{name: "unknown key", header: map[string]any{"alg": "RS256", "kid": "k2"}, want: "unknown key"},
		{name: "changed claims", token: func(tok string) string {
			p := strings.Split(tok, ".")
			c := validClaims(nonce, k)
			c["x-ms-sevsnpvm-hostdata"] = hostdata
			c["exp"] = now.Add(48 * time.Hour).Unix()
			raw, _ := json.Marshal(c)
			return p[0] + "." + base64.RawURLEncoding.EncodeToString(raw) + "." + p[2]
		}, want: "signature"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := validClaims(nonce, k)
			if tc.edit != nil {
				tc.edit(c)
			}
			h := header
			if tc.header != nil {
				h = tc.header
			}
			o := opts
			if tc.opts != nil {
				tc.opts(&o)
			}
			tok := maa.token(t, h, c)
			if tc.token != nil {
				tok = tc.token(tok)
			}
			_, err := Verify(tok, keys, o)
			require.ErrorContains(t, err, tc.want)
		})
	}
}

func TestFetchKeys(t *testing.T) {
	maa := newFakeMAA(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "/certs", r.URL.Path)
		_, _ = w.Write(maa.jwks())
	}))
	defer srv.Close()
	keys, err := FetchKeys(context.Background(), srv.Client(), srv.URL+"/")
	require.NoError(t, err)
	require.Equal(t, maa.key.PublicKey.N, keys["k1"].N)

	_, err = ParseKeys([]byte(`{"keys":[]}`))
	require.Error(t, err)
}
