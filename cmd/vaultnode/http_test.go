package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/channel-io/chx-vault-node/vaultcrypto"
)

func post(t *testing.T, srv *httptest.Server, header, path, body string) (int, map[string]any) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, srv.URL+path, strings.NewReader(body))
	require.NoError(t, err)
	if header != "" {
		req.Header.Set("Authorization", header)
	}
	res, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = res.Body.Close() }()
	var out map[string]any
	_ = json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

func TestHandlerRejectsBadRequests(t *testing.T) {
	f := newFixture(t)
	srv := httptest.NewServer(handler(f.n, "secret", slog.Default()))
	defer srv.Close()

	for _, tc := range []struct {
		name, header, path, body string
		status                   int
		errName                  string
	}{
		{"no token", "", "/v1/revoke", `{"accountId":"a1"}`, 401, "unauthorized"},
		{"token without Bearer", "secret", "/v1/revoke", `{"accountId":"a1"}`, 401, "unauthorized"},
		{"token prefix", "Bearer secre", "/v1/revoke", `{"accountId":"a1"}`, 401, "unauthorized"},
		{"not json", "Bearer secret", "/v1/revoke", `{`, 400, "bad_request"},
		{"wrong shape", "Bearer secret", "/v1/grant", `{"accountId":7}`, 400, "bad_request"},
		{"body over 64 KiB", "Bearer secret", "/v1/revoke", `{"accountId":"` + strings.Repeat("a", 64<<10) + `"}`, 400, "bad_request"},
		{"short nonce", "Bearer secret", "/v1/attestation", `{"nonce":"AAAA"}`, 400, "bad_request"},
		{"account with slash", "Bearer secret", "/v1/revoke", `{"accountId":"a/b"}`, 400, "bad_request"},
		{"envelope that does not open", "Bearer secret", "/v1/grant", `{"accountId":"a1","grantId":"g1","enc":"AAAA","ct":"AAAA"}`, 400, "bad_envelope"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, out := post(t, srv, tc.header, tc.path, tc.body)
			require.Equal(t, tc.status, status)
			require.Equal(t, tc.errName, out["error"])
		})
	}

	res, err := http.Get(srv.URL + "/v1/attestation")
	require.NoError(t, err)
	_ = res.Body.Close()
	require.Equal(t, http.StatusMethodNotAllowed, res.StatusCode)
}

// TestHandlerGrantAndRelease runs the whole flow over HTTP the way the server carries it.
func TestHandlerGrantAndRelease(t *testing.T) {
	f := newFixture(t)
	srv := httptest.NewServer(handler(f.n, "secret", slog.Default()))
	defer srv.Close()
	const auth = "Bearer secret"

	c := f.challenge(t)
	plain, err := json.Marshal(grantPlain{AccountID: "a1", KeyVersion: 2, VSK: f.vsk.Bytes(), Challenge: c, NotAfter: f.clock.t.Add(maxGrantPeriod)})
	require.NoError(t, err)
	enc, ct, err := vaultcrypto.Seal(f.n.seal.PublicKey().Bytes(), vaultcrypto.GrantInfo(f.n.id), vaultcrypto.GrantAAD("a1"), plain)
	require.NoError(t, err)
	body, err := json.Marshal(grantRequest{AccountID: "a1", GrantID: "g1", Enc: enc, Ct: ct})
	require.NoError(t, err)
	status, out := post(t, srv, auth, "/v1/grant", string(body))
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, f.n.id, out["nodeId"])
	require.NotEmpty(t, out["sig"])

	// The same envelope again: its challenge is spent.
	status, out = post(t, srv, auth, "/v1/grant", string(body))
	require.Equal(t, http.StatusBadRequest, status)
	require.Equal(t, "bad_challenge", out["error"])

	worker, err := ecdh.X25519().GenerateKey(rand.Reader)
	require.NoError(t, err)
	body, err = json.Marshal(releaseRequest{AccountID: "a1", Item: f.item(t, "a1", "example.com"), Origin: "https://login.example.com",
		SealTo: worker.PublicKey().Bytes(), RunID: "run1", InitiatedBy: "routine"})
	require.NoError(t, err)
	status, out = post(t, srv, auth, "/v1/release", string(body))
	require.Equal(t, http.StatusOK, status)
	var rel releaseResponse
	raw, err := json.Marshal(out)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &rel))
	opened, err := vaultcrypto.Open(worker, rel.Enc, vaultcrypto.ReleaseInfo("a1"), vaultcrypto.ReleaseAAD("a1", "site-1", "https://login.example.com"), rel.Ct)
	require.NoError(t, err)
	require.JSONEq(t, `{"username":"u","password":"p"}`, string(opened))

	f.log.fail = true
	status, out = post(t, srv, auth, "/v1/release", string(body))
	require.Equal(t, http.StatusServiceUnavailable, status)
	require.Equal(t, "log_unavailable", out["error"])
	require.Equal(t, []string{kindGrantAccepted, kindItemReleased}, kinds(f.events(t, "a1")))
}

// FuzzOriginMatches checks that an accepted origin is always a bare https origin of the domain.
func FuzzOriginMatches(f *testing.F) {
	for _, s := range []string{"https://example.com", "https://login.example.com", "https://example.com:443", "http://example.com",
		"https://example.com.evil.test", "https://evilexample.com", "https://user@example.com", "https://EXAMPLE.com", "https://example.com/"} {
		f.Add(s, "example.com")
	}
	f.Fuzz(func(t *testing.T, origin, domain string) {
		if !originMatches(origin, domain) {
			return
		}
		u, err := url.Parse(origin)
		require.NoError(t, err)
		require.Equal(t, "https", u.Scheme)
		require.Equal(t, origin, "https://"+u.Host)
		host := strings.ToLower(u.Hostname())
		require.True(t, host == domain || strings.HasSuffix(host, "."+domain), "origin %q domain %q", origin, domain)
	})
}
