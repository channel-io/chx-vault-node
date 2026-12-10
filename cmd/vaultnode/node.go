package main

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/channel-io/chx-vault-node/vaultcrypto"
)

const (
	keySize        = 32
	challengeTTL   = 5 * time.Minute
	maxChallenges  = 4096
	maxGrantPeriod = 7 * 24 * time.Hour
)

// Log kinds. The app reads them in the key-use history.
const (
	kindGrantAccepted = "grant_accepted"
	kindItemReleased  = "item_released"
	kindGrantRevoked  = "grant_revoked"
	kindGrantExpired  = "grant_expired"
)

// nodeError is an error the server sees by name. The server client maps these names.
type nodeError struct {
	status int
	name   string
}

func (e *nodeError) Error() string { return e.name }

var (
	errBadRequest   = &nodeError{400, "bad_request"}
	errBadEnvelope  = &nodeError{400, "bad_envelope"}
	errBadChallenge = &nodeError{400, "bad_challenge"}
	errNotAllowed   = &nodeError{403, "not_allowed"}
	errNoGrant      = &nodeError{409, "no_grant"}
	errBusy         = &nodeError{503, "busy"}
	errLogFailed    = &nodeError{503, "log_unavailable"}
)

// attester gets an MAA token whose runtime data is the given JSON.
type attester interface {
	Attest(ctx context.Context, runtimeData []byte) (string, error)
}

// logStore writes one log entry. It must fail when the name already exists.
type logStore interface {
	Put(ctx context.Context, name string, body []byte) error
}

type challenge struct {
	at  time.Time
	seq uint64
}

type grant struct {
	id         string
	vsk        []byte
	keyVersion int64
	notAfter   time.Time
}

type account struct {
	mu sync.Mutex
	// vpk is the key log entries are sealed to. It stays after the grant ends so later entries still seal.
	vpk      []byte
	seq      int64
	prevHash []byte
	// prevAt is the at of the last entry, written or not. The next entry carries it.
	prevAt string
	grant  *grant
	// revokedAt is the challenge counter at the last revoke. Older challenges cannot grant again.
	revokedAt uint64
}

// node holds every grant in memory. The seal and sign keys never leave it; a restart is a new node.
type node struct {
	id     string
	seal   *ecdh.PrivateKey
	sign   ed25519.PrivateKey
	attest attester
	log    logStore
	now    func() time.Time

	mu         sync.Mutex
	issued     uint64
	challenges map[string]challenge
	accounts   map[string]*account
}

func newNode(a attester, log logStore, now func() time.Time) (*node, error) {
	seal, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	_, sign, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	id := make([]byte, 8)
	if _, err := rand.Read(id); err != nil {
		return nil, err
	}
	return &node{
		id: "n-" + hex.EncodeToString(id), seal: seal, sign: sign, attest: a, log: log, now: now,
		challenges: map[string]challenge{}, accounts: map[string]*account{},
	}, nil
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// validAccount keeps the account ID usable as one log path segment.
func validAccount(id string) bool {
	return id != "" && !strings.ContainsAny(id, "/\\") && id != "." && id != ".."
}

func (n *node) account(id string) *account {
	n.mu.Lock()
	defer n.mu.Unlock()
	a := n.accounts[id]
	if a == nil {
		a = &account{prevHash: make([]byte, sha256.Size)}
		n.accounts[id] = a
	}
	return a
}

// runtimeData goes into the MAA token. The app checks the nonce and takes both node keys from it.
type runtimeData struct {
	Nonce   []byte `json:"nonce"`
	SealKey []byte `json:"sealKey"`
	SignKey []byte `json:"signKey"`
}

type attestation struct {
	NodeID       string `json:"nodeId"`
	Attestation  string `json:"attestation"`
	Challenge    []byte `json:"challenge"`
	ChallengeSig []byte `json:"challengeSig"`
}

// Attestation issues a one-use challenge with a fresh MAA token for the nonce.
func (n *node) Attestation(ctx context.Context, nonce []byte) (*attestation, error) {
	if len(nonce) != keySize {
		return nil, errBadRequest
	}
	runtime, err := json.Marshal(runtimeData{Nonce: nonce, SealKey: n.seal.PublicKey().Bytes(), SignKey: n.sign.Public().(ed25519.PublicKey)})
	if err != nil {
		return nil, err
	}
	token, err := n.attest.Attest(ctx, runtime)
	if err != nil {
		return nil, err
	}
	c := make([]byte, keySize)
	if _, err := rand.Read(c); err != nil {
		return nil, err
	}
	now := n.now()
	n.mu.Lock()
	for k, v := range n.challenges {
		if now.Sub(v.at) > challengeTTL {
			delete(n.challenges, k)
		}
	}
	if len(n.challenges) >= maxChallenges {
		n.mu.Unlock()
		return nil, errBusy
	}
	n.issued++
	n.challenges[string(c)] = challenge{at: now, seq: n.issued}
	n.mu.Unlock()
	return &attestation{NodeID: n.id, Attestation: token, Challenge: c, ChallengeSig: ed25519.Sign(n.sign, vaultcrypto.ChallengeMessage(n.id, c, nonce))}, nil
}

// grantPlain is the envelope plaintext the app seals to the node seal key.
type grantPlain struct {
	AccountID  string    `json:"accountId"`
	KeyVersion int64     `json:"keyVersion"`
	VSK        []byte    `json:"vsk"`
	Challenge  []byte    `json:"challenge"`
	NotAfter   time.Time `json:"notAfter"`
}

type grantRequest struct {
	AccountID string `json:"accountId"`
	GrantID   string `json:"grantId"`
	Enc       []byte `json:"enc"`
	Ct        []byte `json:"ct"`
}

type grantResponse struct {
	NodeID     string    `json:"nodeId"`
	NotAfter   time.Time `json:"notAfter"`
	KeyVersion int64     `json:"keyVersion"`
	Sig        []byte    `json:"sig"`
}

// Grant keeps the VSK the app sealed to this node until notAfter. It logs the grant before keeping it,
// and signs the acceptance so the app need not trust the server about which nodes hold the key.
func (n *node) Grant(ctx context.Context, q grantRequest) (*grantResponse, error) {
	if !validAccount(q.AccountID) || q.GrantID == "" {
		return nil, errBadRequest
	}
	raw, err := vaultcrypto.Open(n.seal, q.Enc, vaultcrypto.GrantInfo(n.id), vaultcrypto.GrantAAD(q.AccountID), q.Ct)
	if err != nil {
		return nil, errBadEnvelope
	}
	var p grantPlain
	err = json.Unmarshal(raw, &p)
	wipe(raw)
	if err != nil {
		return nil, errBadEnvelope
	}
	// The challenge is spent on first use, even when the grant then fails.
	n.mu.Lock()
	c, ok := n.challenges[string(p.Challenge)]
	delete(n.challenges, string(p.Challenge))
	n.mu.Unlock()
	now := n.now()
	if p.AccountID != q.AccountID || len(p.VSK) != keySize || p.KeyVersion < 1 || !p.NotAfter.After(now) || p.NotAfter.Sub(now) > maxGrantPeriod {
		wipe(p.VSK)
		return nil, errBadEnvelope
	}
	key, err := ecdh.X25519().NewPrivateKey(p.VSK)
	if err != nil {
		wipe(p.VSK)
		return nil, errBadEnvelope
	}
	if !ok || now.Sub(c.at) > challengeTTL {
		wipe(p.VSK)
		return nil, errBadChallenge
	}
	a := n.account(q.AccountID)
	a.mu.Lock()
	defer a.mu.Unlock()
	if c.seq <= a.revokedAt {
		wipe(p.VSK)
		return nil, errBadChallenge
	}
	n.expireLocked(ctx, q.AccountID, a)
	a.vpk = key.PublicKey().Bytes()
	if _, err := n.writeLog(ctx, q.AccountID, a, logEvent{Kind: kindGrantAccepted, GrantID: q.GrantID, KeyVersion: p.KeyVersion}); err != nil {
		wipe(p.VSK)
		return nil, errLogFailed
	}
	if a.grant != nil {
		wipe(a.grant.vsk)
	}
	a.grant = &grant{id: q.GrantID, vsk: p.VSK, keyVersion: p.KeyVersion, notAfter: p.NotAfter}
	sig := ed25519.Sign(n.sign, vaultcrypto.AcceptMessage(n.id, q.AccountID, q.GrantID, p.KeyVersion, p.NotAfter.UnixMilli()))
	return &grantResponse{NodeID: n.id, NotAfter: p.NotAfter, KeyVersion: p.KeyVersion, Sig: sig}, nil
}

type revokeRequest struct {
	AccountID string `json:"accountId"`
	GrantID   string `json:"grantId"`
}

type revokeResponse struct {
	NodeID string `json:"nodeId"`
	Sig    []byte `json:"sig"`
}

// Revoke drops the grant when grantId is empty or names the grant this node holds.
// Another grantId changes nothing, so a late revoke of an old grant keeps a newer one.
// The signed receipt says this node no longer holds grantId for the account.
func (n *node) Revoke(ctx context.Context, q revokeRequest) (*revokeResponse, error) {
	if !validAccount(q.AccountID) {
		return nil, errBadRequest
	}
	a := n.account(q.AccountID)
	a.mu.Lock()
	defer a.mu.Unlock()
	n.expireLocked(ctx, q.AccountID, a)
	if q.GrantID == "" || (a.grant != nil && a.grant.id == q.GrantID) {
		if a.grant != nil {
			// A failed log write must not keep the key; the seq gap shows in the app.
			_, _ = n.writeLog(ctx, q.AccountID, a, logEvent{Kind: kindGrantRevoked, GrantID: a.grant.id, KeyVersion: a.grant.keyVersion})
			wipe(a.grant.vsk)
			a.grant = nil
		}
		n.mu.Lock()
		a.revokedAt = n.issued
		n.mu.Unlock()
	}
	return &revokeResponse{NodeID: n.id, Sig: ed25519.Sign(n.sign, vaultcrypto.RevokeMessage(n.id, q.AccountID, q.GrantID))}, nil
}

type releaseItem struct {
	ItemKey    string `json:"itemKey"`
	Domain     string `json:"domain"`
	Version    int64  `json:"version"`
	KeyVersion int64  `json:"keyVersion"`
	Enc        []byte `json:"enc"`
	Ciphertext []byte `json:"ciphertext"`
}

type releaseRequest struct {
	AccountID   string      `json:"accountId"`
	Item        releaseItem `json:"item"`
	Origin      string      `json:"origin"`
	SealTo      []byte      `json:"sealTo"`
	RunID       string      `json:"runId"`
	InitiatedBy string      `json:"initiatedBy"`
}

type releaseResponse struct {
	Enc []byte `json:"enc"`
	Ct  []byte `json:"ct"`
	Seq int64  `json:"seq"`
}

// Release opens one item and seals it to the browser worker key, only for a page of the item domain.
// The value leaves only after its log entry is stored.
func (n *node) Release(ctx context.Context, q releaseRequest) (*releaseResponse, error) {
	if !validAccount(q.AccountID) || q.Item.ItemKey == "" || q.RunID == "" || len(q.SealTo) != keySize {
		return nil, errBadRequest
	}
	if q.InitiatedBy != "user" && q.InitiatedBy != "routine" {
		return nil, errBadRequest
	}
	if !originMatches(q.Origin, q.Item.Domain) {
		return nil, errNotAllowed
	}
	a := n.account(q.AccountID)
	a.mu.Lock()
	defer a.mu.Unlock()
	n.expireLocked(ctx, q.AccountID, a)
	g := a.grant
	if g == nil {
		return nil, errNoGrant
	}
	if q.Item.KeyVersion != g.keyVersion {
		return nil, errNotAllowed
	}
	key, err := ecdh.X25519().NewPrivateKey(g.vsk)
	if err != nil {
		return nil, err
	}
	plain, err := vaultcrypto.Open(key, q.Item.Enc, vaultcrypto.ItemInfo(q.AccountID, q.Item.ItemKey),
		vaultcrypto.ItemAAD(q.AccountID, q.Item.ItemKey, q.Item.Domain, q.Item.Version), q.Item.Ciphertext)
	if err != nil {
		return nil, errNotAllowed
	}
	defer wipe(plain)
	seq, err := n.writeLog(ctx, q.AccountID, a, logEvent{
		Kind: kindItemReleased, GrantID: g.id, KeyVersion: g.keyVersion, ItemKey: q.Item.ItemKey, Domain: q.Item.Domain,
		Origin: q.Origin, RunID: q.RunID, InitiatedBy: q.InitiatedBy,
	})
	if err != nil {
		return nil, errLogFailed
	}
	enc, ct, err := vaultcrypto.Seal(q.SealTo, vaultcrypto.ReleaseInfo(q.AccountID), vaultcrypto.ReleaseAAD(q.AccountID, q.Item.ItemKey, q.Origin), plain)
	if err != nil {
		return nil, errBadRequest
	}
	return &releaseResponse{Enc: enc, Ct: ct, Seq: seq}, nil
}

// originMatches accepts an https origin whose host is the domain or under it. The domain is already normalized.
func originMatches(origin, domain string) bool {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || domain == "" {
		return false
	}
	if origin != u.Scheme+"://"+u.Host {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return host == domain || strings.HasSuffix(host, "."+domain)
}

// Sweep ends every grant past notAfter. Requests also check, so the sweep only shortens how long a key stays.
func (n *node) Sweep(ctx context.Context) {
	n.mu.Lock()
	ids := make([]string, 0, len(n.accounts))
	for id := range n.accounts {
		ids = append(ids, id)
	}
	n.mu.Unlock()
	for _, id := range ids {
		a := n.account(id)
		a.mu.Lock()
		n.expireLocked(ctx, id, a)
		a.mu.Unlock()
	}
}

func (n *node) expireLocked(ctx context.Context, accountID string, a *account) {
	g := a.grant
	if g == nil || n.now().Before(g.notAfter) {
		return
	}
	_, _ = n.writeLog(ctx, accountID, a, logEvent{Kind: kindGrantExpired, GrantID: g.id, KeyVersion: g.keyVersion})
	wipe(g.vsk)
	a.grant = nil
}

// logEvent is the plaintext of a log entry. Only the app can open it with the VSK.
type logEvent struct {
	Kind        string `json:"kind"`
	GrantID     string `json:"grantId"`
	KeyVersion  int64  `json:"keyVersion"`
	ItemKey     string `json:"itemKey,omitempty"`
	Domain      string `json:"domain,omitempty"`
	Origin      string `json:"origin,omitempty"`
	RunID       string `json:"runId,omitempty"`
	InitiatedBy string `json:"initiatedBy,omitempty"`
	At          string `json:"at"`
	// PrevAt is the at of the entry before this one on this node, also when that write failed. The
	// first entry has none. The app accepts a missing earlier entry only when PrevAt is past retention.
	PrevAt string `json:"prevAt,omitempty"`
}

// logBody is the stored entry. The server reads the same shape.
type logBody struct {
	PrevHash []byte `json:"prevHash"`
	Enc      []byte `json:"enc"`
	Ct       []byte `json:"ct"`
	Sig      []byte `json:"sig"`
}

// writeLog stores the next entry under {account}/{node}/{seq:020d}. The seq moves on even when the
// write fails: the entry may have been stored before the error, and a gap is safer than a stuck chain.
func (n *node) writeLog(ctx context.Context, accountID string, a *account, e logEvent) (int64, error) {
	e.At, e.PrevAt = n.now().UTC().Format(time.RFC3339Nano), a.prevAt
	plain, err := json.Marshal(e)
	if err != nil {
		return 0, err
	}
	seq, prev := a.seq+1, a.prevHash
	enc, ct, err := vaultcrypto.Seal(a.vpk, vaultcrypto.LogInfo(accountID, n.id), vaultcrypto.LogAAD(seq, prev), plain)
	if err != nil {
		return 0, err
	}
	msg := vaultcrypto.LogMessage(accountID, n.id, seq, prev, enc, ct)
	sig := ed25519.Sign(n.sign, msg)
	body, err := json.Marshal(logBody{PrevHash: prev, Enc: enc, Ct: ct, Sig: sig})
	if err != nil {
		return 0, err
	}
	next := sha256.Sum256(append(msg, sig...))
	a.seq, a.prevHash, a.prevAt = seq, next[:], e.At
	if err := n.log.Put(ctx, fmt.Sprintf("%s/%s/%020d", accountID, n.id, seq), body); err != nil {
		return 0, err
	}
	return seq, nil
}
