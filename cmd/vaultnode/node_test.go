package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/channel-io/chx-vault-node/vaultcrypto"
)

type fakeAttester struct{ runtime []byte }

func (f *fakeAttester) Attest(_ context.Context, runtime []byte) (string, error) {
	f.runtime = runtime
	return "maa-token", nil
}

type memLog struct {
	mu      sync.Mutex
	entries map[string][]byte
	fail    bool
}

func (m *memLog) Put(_ context.Context, name string, body []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail {
		return errors.New("down")
	}
	if _, ok := m.entries[name]; ok {
		return errors.New("exists")
	}
	m.entries[name] = body
	return nil
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

type fixture struct {
	n     *node
	att   *fakeAttester
	log   *memLog
	clock *clock
	vsk   *ecdh.PrivateKey
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{att: &fakeAttester{}, log: &memLog{entries: map[string][]byte{}}, clock: &clock{t: time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)}}
	n, err := newNode(f.att, f.log, f.clock.now)
	require.NoError(t, err)
	f.n = n
	f.vsk, err = ecdh.X25519().GenerateKey(rand.Reader)
	require.NoError(t, err)
	return f
}

// grant runs attestation and sends an envelope the way the app does.
func (f *fixture) grant(t *testing.T, accountID, grantID string, period time.Duration) (*grantResponse, error) {
	t.Helper()
	c := f.challenge(t)
	return f.grantWith(t, accountID, grantID, c, period)
}

func (f *fixture) challenge(t *testing.T) []byte {
	t.Helper()
	nonce := bytes.Repeat([]byte{7}, keySize)
	a, err := f.n.Attestation(context.Background(), nonce)
	require.NoError(t, err)
	var rt runtimeData
	require.NoError(t, json.Unmarshal(f.att.runtime, &rt))
	require.Equal(t, nonce, rt.Nonce)
	require.True(t, ed25519.Verify(rt.SignKey, vaultcrypto.ChallengeMessage(a.NodeID, a.Challenge, nonce), a.ChallengeSig))
	return a.Challenge
}

func (f *fixture) grantWith(t *testing.T, accountID, grantID string, c []byte, period time.Duration) (*grantResponse, error) {
	t.Helper()
	plain, err := json.Marshal(grantPlain{AccountID: accountID, KeyVersion: 2, VSK: f.vsk.Bytes(), Challenge: c, NotAfter: f.clock.t.Add(period)})
	require.NoError(t, err)
	enc, ct, err := vaultcrypto.Seal(f.n.seal.PublicKey().Bytes(), vaultcrypto.GrantInfo(f.n.id), vaultcrypto.GrantAAD(accountID), plain)
	require.NoError(t, err)
	return f.n.Grant(context.Background(), grantRequest{AccountID: accountID, GrantID: grantID, Enc: enc, Ct: ct})
}

func (f *fixture) item(t *testing.T, accountID, domain string) releaseItem {
	t.Helper()
	enc, ct, err := vaultcrypto.Seal(f.vsk.PublicKey().Bytes(), vaultcrypto.ItemInfo(accountID, "site-1"), vaultcrypto.ItemAAD(accountID, "site-1", domain, 3),
		[]byte(`{"username":"u","password":"p"}`))
	require.NoError(t, err)
	return releaseItem{ItemKey: "site-1", Domain: domain, Version: 3, KeyVersion: 2, Enc: enc, Ciphertext: ct}
}

func (f *fixture) release(t *testing.T, accountID, origin string, item releaseItem) (*ecdh.PrivateKey, *releaseResponse, error) {
	t.Helper()
	worker, err := ecdh.X25519().GenerateKey(rand.Reader)
	require.NoError(t, err)
	out, err := f.n.Release(context.Background(), releaseRequest{AccountID: accountID, Item: item, Origin: origin, SealTo: worker.PublicKey().Bytes(), RunID: "run1", InitiatedBy: "user"})
	return worker, out, err
}

// events opens the account's log the way the app does and checks signatures, seq and the hash chain.
func (f *fixture) events(t *testing.T, accountID string) []logEvent {
	t.Helper()
	var names []string
	for name := range f.log.entries {
		if strings.HasPrefix(name, accountID+"/"+f.n.id+"/") {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	prev := make([]byte, sha256.Size)
	prevAt := ""
	var out []logEvent
	for i, name := range names {
		seq := int64(i + 1)
		require.Equal(t, fmt.Sprintf("%s/%s/%020d", accountID, f.n.id, seq), name)
		e, prevHash, next := f.entry(t, accountID, seq)
		require.Equal(t, prev, prevHash)
		require.Equal(t, prevAt, e.PrevAt)
		out = append(out, e)
		prev, prevAt = next, e.At
	}
	return out
}

// entry opens one entry and checks its signature. It returns the entry's prevHash and the hash the next
// entry links to.
func (f *fixture) entry(t *testing.T, accountID string, seq int64) (logEvent, []byte, []byte) {
	t.Helper()
	var rt runtimeData
	require.NoError(t, json.Unmarshal(f.att.runtime, &rt))
	raw, ok := f.log.entries[fmt.Sprintf("%s/%s/%020d", accountID, f.n.id, seq)]
	require.True(t, ok)
	var b logBody
	require.NoError(t, json.Unmarshal(raw, &b))
	msg := vaultcrypto.LogMessage(accountID, f.n.id, seq, b.PrevHash, b.Enc, b.Ct)
	require.True(t, ed25519.Verify(rt.SignKey, msg, b.Sig))
	plain, err := vaultcrypto.Open(f.vsk, b.Enc, vaultcrypto.LogInfo(accountID, f.n.id), vaultcrypto.LogAAD(seq, b.PrevHash), b.Ct)
	require.NoError(t, err)
	var e logEvent
	require.NoError(t, json.Unmarshal(plain, &e))
	h := sha256.Sum256(append(msg, b.Sig...))
	return e, b.PrevHash, h[:]
}

func kinds(events []logEvent) []string {
	out := make([]string, len(events))
	for i, e := range events {
		out[i] = e.Kind
	}
	return out
}

func TestReleaseSealsToWorkerAfterLogging(t *testing.T) {
	f := newFixture(t)
	g, err := f.grant(t, "a1", "g1", 72*time.Hour)
	require.NoError(t, err)
	require.Equal(t, f.n.id, g.NodeID)
	require.Equal(t, int64(2), g.KeyVersion)
	var rt runtimeData
	require.NoError(t, json.Unmarshal(f.att.runtime, &rt))
	require.True(t, ed25519.Verify(rt.SignKey, vaultcrypto.AcceptMessage(g.NodeID, "a1", "g1", 2, f.clock.t.Add(72*time.Hour).UnixMilli()), g.Sig))
	require.False(t, ed25519.Verify(rt.SignKey, vaultcrypto.AcceptMessage(g.NodeID, "a1", "g2", 2, f.clock.t.Add(72*time.Hour).UnixMilli()), g.Sig))

	worker, out, err := f.release(t, "a1", "https://login.example.com", f.item(t, "a1", "example.com"))
	require.NoError(t, err)
	require.Equal(t, int64(2), out.Seq)
	plain, err := vaultcrypto.Open(worker, out.Enc, vaultcrypto.ReleaseInfo("a1"), vaultcrypto.ReleaseAAD("a1", "site-1", "https://login.example.com"), out.Ct)
	require.NoError(t, err)
	require.JSONEq(t, `{"username":"u","password":"p"}`, string(plain))

	events := f.events(t, "a1")
	require.Equal(t, []string{kindGrantAccepted, kindItemReleased}, kinds(events))
	require.Equal(t, "https://login.example.com", events[1].Origin)
	require.Equal(t, "g1", events[1].GrantID)
}

func TestReleaseRefuses(t *testing.T) {
	tests := []struct {
		name   string
		origin string
		edit   func(*releaseItem)
		want   error
	}{
		{name: "other site", origin: "https://example.com.evil.test", want: errNotAllowed},
		{name: "suffix without dot", origin: "https://evilexample.com", want: errNotAllowed},
		{name: "plain http", origin: "http://login.example.com", want: errNotAllowed},
		{name: "origin with path", origin: "https://login.example.com/login", want: errNotAllowed},
		{name: "item for another domain", origin: "https://evil.test", edit: func(i *releaseItem) { i.Domain = "evil.test" }, want: errNotAllowed},
		{name: "another key version", origin: "https://login.example.com", edit: func(i *releaseItem) { i.KeyVersion = 1 }, want: errNotAllowed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t)
			_, err := f.grant(t, "a1", "g1", time.Hour)
			require.NoError(t, err)
			item := f.item(t, "a1", "example.com")
			if tt.edit != nil {
				tt.edit(&item)
			}
			_, _, err = f.release(t, "a1", tt.origin, item)
			require.ErrorIs(t, err, tt.want)
			require.Equal(t, []string{kindGrantAccepted}, kinds(f.events(t, "a1")))
		})
	}
}

func TestReleaseWithoutGrant(t *testing.T) {
	f := newFixture(t)
	_, _, err := f.release(t, "a1", "https://example.com", f.item(t, "a1", "example.com"))
	require.ErrorIs(t, err, errNoGrant)
}

func TestReleaseKeepsValueWhenLogFails(t *testing.T) {
	f := newFixture(t)
	_, err := f.grant(t, "a1", "g1", time.Hour)
	require.NoError(t, err)
	f.log.fail = true
	_, out, err := f.release(t, "a1", "https://example.com", f.item(t, "a1", "example.com"))
	require.ErrorIs(t, err, errLogFailed)
	require.Nil(t, out)
}

func TestEntryAfterFailedWriteCarriesItsTime(t *testing.T) {
	f := newFixture(t)
	_, err := f.grant(t, "a1", "g1", time.Hour)
	require.NoError(t, err)
	f.clock.t = f.clock.t.Add(time.Minute)
	failedAt := f.clock.t.Format(time.RFC3339Nano)
	f.log.fail = true
	_, _, err = f.release(t, "a1", "https://example.com", f.item(t, "a1", "example.com"))
	require.ErrorIs(t, err, errLogFailed)
	f.log.fail = false
	f.clock.t = f.clock.t.Add(time.Minute)
	_, err = f.n.Revoke(context.Background(), revokeRequest{AccountID: "a1", GrantID: "g1"})
	require.NoError(t, err)

	e, _, _ := f.entry(t, "a1", 3)
	require.Equal(t, kindGrantRevoked, e.Kind)
	require.Equal(t, failedAt, e.PrevAt)
}

func TestGrantChallengeIsOneUse(t *testing.T) {
	f := newFixture(t)
	c := f.challenge(t)
	_, err := f.grantWith(t, "a1", "g1", c, time.Hour)
	require.NoError(t, err)
	_, err = f.grantWith(t, "a1", "g2", c, time.Hour)
	require.ErrorIs(t, err, errBadChallenge)
}

func TestGrantSpendsChallengeOfRefusedEnvelope(t *testing.T) {
	f := newFixture(t)
	c := f.challenge(t)
	_, err := f.grantWith(t, "a1", "g1", c, maxGrantPeriod+time.Hour)
	require.ErrorIs(t, err, errBadEnvelope)
	_, err = f.grantWith(t, "a1", "g1", c, time.Hour)
	require.ErrorIs(t, err, errBadChallenge)
}

func TestGrantRefusesOldChallenge(t *testing.T) {
	f := newFixture(t)
	c := f.challenge(t)
	f.clock.t = f.clock.t.Add(challengeTTL + time.Second)
	_, err := f.grantWith(t, "a1", "g1", c, time.Hour)
	require.ErrorIs(t, err, errBadChallenge)
}

func TestGrantRefusesEnvelopeForAnotherAccount(t *testing.T) {
	f := newFixture(t)
	c := f.challenge(t)
	plain, err := json.Marshal(grantPlain{AccountID: "a1", KeyVersion: 2, VSK: f.vsk.Bytes(), Challenge: c, NotAfter: f.clock.t.Add(time.Hour)})
	require.NoError(t, err)
	enc, ct, err := vaultcrypto.Seal(f.n.seal.PublicKey().Bytes(), vaultcrypto.GrantInfo(f.n.id), vaultcrypto.GrantAAD("a1"), plain)
	require.NoError(t, err)
	_, err = f.n.Grant(context.Background(), grantRequest{AccountID: "a2", GrantID: "g1", Enc: enc, Ct: ct})
	require.ErrorIs(t, err, errBadEnvelope)
}

func TestGrantRefusesLongPeriod(t *testing.T) {
	f := newFixture(t)
	_, err := f.grant(t, "a1", "g1", maxGrantPeriod+time.Hour)
	require.ErrorIs(t, err, errBadEnvelope)
}

func TestRevokeOfAnotherGrantKeepsCurrent(t *testing.T) {
	f := newFixture(t)
	_, err := f.grant(t, "a1", "g2", time.Hour)
	require.NoError(t, err)
	out, err := f.n.Revoke(context.Background(), revokeRequest{AccountID: "a1", GrantID: "g1"})
	require.NoError(t, err)
	var rt runtimeData
	require.NoError(t, json.Unmarshal(f.att.runtime, &rt))
	require.True(t, ed25519.Verify(rt.SignKey, vaultcrypto.RevokeMessage(f.n.id, "a1", "g1"), out.Sig))
	_, _, err = f.release(t, "a1", "https://example.com", f.item(t, "a1", "example.com"))
	require.NoError(t, err)
}

func TestRevokeDropsGrantAndOlderChallenges(t *testing.T) {
	f := newFixture(t)
	old := f.challenge(t)
	_, err := f.grant(t, "a1", "g1", time.Hour)
	require.NoError(t, err)
	_, err = f.n.Revoke(context.Background(), revokeRequest{AccountID: "a1", GrantID: "g1"})
	require.NoError(t, err)
	_, _, err = f.release(t, "a1", "https://example.com", f.item(t, "a1", "example.com"))
	require.ErrorIs(t, err, errNoGrant)
	_, err = f.grantWith(t, "a1", "g2", old, time.Hour)
	require.ErrorIs(t, err, errBadChallenge)
	_, err = f.grant(t, "a1", "g3", time.Hour)
	require.NoError(t, err)
	require.Equal(t, []string{kindGrantAccepted, kindGrantRevoked, kindGrantAccepted}, kinds(f.events(t, "a1")))
}

func TestGrantExpires(t *testing.T) {
	f := newFixture(t)
	_, err := f.grant(t, "a1", "g1", time.Hour)
	require.NoError(t, err)
	f.clock.t = f.clock.t.Add(time.Hour)
	f.n.Sweep(context.Background())
	_, _, err = f.release(t, "a1", "https://example.com", f.item(t, "a1", "example.com"))
	require.ErrorIs(t, err, errNoGrant)
	require.Equal(t, []string{kindGrantAccepted, kindGrantExpired}, kinds(f.events(t, "a1")))
}

func TestHandlerMatchesServerClient(t *testing.T) {
	f := newFixture(t)
	srv := httptest.NewServer(handler(f.n, "secret", slog.Default()))
	defer srv.Close()
	call := func(token, path, body string) (int, map[string]any) {
		req, err := http.NewRequest(http.MethodPost, srv.URL+path, strings.NewReader(body))
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer "+token)
		res, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		defer func() { _ = res.Body.Close() }()
		var out map[string]any
		require.NoError(t, json.NewDecoder(res.Body).Decode(&out))
		return res.StatusCode, out
	}
	status, _ := call("wrong", "/v1/revoke", `{"accountId":"a1"}`)
	require.Equal(t, http.StatusUnauthorized, status)
	status, out := call("secret", "/v1/attestation", `{"nonce":"`+strings.Repeat("A", 43)+`="}`)
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, f.n.id, out["nodeId"])
	require.Equal(t, "maa-token", out["attestation"])
	status, out = call("secret", "/v1/release", `{"accountId":"a1","item":{"itemKey":"k","domain":"example.com","keyVersion":1},"origin":"https://example.com","sealTo":"`+strings.Repeat("A", 43)+`=","runId":"r","initiatedBy":"user"}`)
	require.Equal(t, http.StatusConflict, status)
	require.Equal(t, "no_grant", out["error"])
}
