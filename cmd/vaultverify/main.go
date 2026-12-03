// Command vaultverify checks that a running Vault node is the program of an accepted policy hash,
// with the checks the app makes before it hands the node a key (docs/protocol.md, "Attestation").
//
//	vaultverify -maa sharedkrc.krc.attest.azure.net -hostdata <hash>[,<hash>] -url https://node:8443 [-ca ca.crt]
//	vaultverify -maa sharedkrc.krc.attest.azure.net -hostdata <hash> -in response.json -nonce <hex>
//
// With -url it sends a fresh nonce to /v1/attestation, with the bearer token in VAULT_NODE_TOKEN.
// With -in it checks a saved /v1/attestation response for the nonce that was sent.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/channel-io/chx-vault-node/attestation"
)

type response struct {
	NodeID       string `json:"nodeId"`
	Attestation  string `json:"attestation"`
	Challenge    []byte `json:"challenge"`
	ChallengeSig []byte `json:"challengeSig"`
}

func main() {
	maa := flag.String("maa", "", "MAA endpoint the token must come from, such as sharedkrc.krc.attest.azure.net")
	hostdata := flag.String("hostdata", "", "accepted CCE policy hashes, comma separated")
	nodeURL := flag.String("url", "", "node base URL; the token is read from VAULT_NODE_TOKEN")
	caFile := flag.String("ca", "", "PEM file of the CA that issued the node's TLS certificate")
	in := flag.String("in", "", "saved /v1/attestation response")
	nonceHex := flag.String("nonce", "", "hex nonce of the saved response")
	flag.Parse()
	if err := run(*maa, *hostdata, *nodeURL, *caFile, *in, *nonceHex); err != nil {
		fmt.Fprintln(os.Stderr, "FAIL:", err)
		os.Exit(1)
	}
}

func run(maa, hostdata, nodeURL, caFile, in, nonceHex string) error {
	if maa == "" || hostdata == "" || (nodeURL == "") == (in == "") {
		return errors.New("need -maa, -hostdata and one of -url or -in")
	}
	issuer := maa
	if !strings.HasPrefix(issuer, "https://") {
		issuer = "https://" + issuer
	}
	var accepted []string
	for h := range strings.SplitSeq(hostdata, ",") {
		h = strings.ToLower(strings.TrimSpace(h))
		if !attestation.ValidHostdata(h) {
			return fmt.Errorf("hostdata %q is not 64 hex characters", h)
		}
		accepted = append(accepted, h)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var (
		res   response
		nonce []byte
		err   error
	)
	if nodeURL != "" {
		nonce = make([]byte, 32)
		if _, err := rand.Read(nonce); err != nil {
			return err
		}
		if res, err = fetch(ctx, nodeURL, caFile, nonce); err != nil {
			return err
		}
	} else {
		if nonce, err = hex.DecodeString(nonceHex); err != nil {
			return errors.New("-nonce is not hex")
		}
		raw, err := os.ReadFile(in)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(raw, &res); err != nil {
			return fmt.Errorf("%s: %w", in, err)
		}
	}

	keys, err := attestation.FetchKeys(ctx, &http.Client{Timeout: 15 * time.Second}, issuer)
	if err != nil {
		return err
	}
	node, err := attestation.Verify(res.Attestation, keys, attestation.Options{Issuer: issuer, Hostdata: accepted, Nonce: nonce})
	if err != nil {
		return err
	}
	if err := node.VerifyChallenge(res.NodeID, res.Challenge, nonce, res.ChallengeSig); err != nil {
		return err
	}
	fmt.Printf("OK\nnode      %s\nhostdata  %s\nsealKey   %x\nsignKey   %x\n", res.NodeID, node.Hostdata, node.SealKey, []byte(node.SignKey))
	return nil
}

func fetch(ctx context.Context, nodeURL, caFile string, nonce []byte) (response, error) {
	var res response
	token := os.Getenv("VAULT_NODE_TOKEN")
	if token == "" {
		return res, errors.New("VAULT_NODE_TOKEN is empty")
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS13}
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return res, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return res, errors.New("-ca holds no certificate")
		}
		tlsConfig.RootCAs = pool
	}
	client := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsConfig}}
	body, err := json.Marshal(map[string][]byte{"nonce": nonce})
	if err != nil {
		return res, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(nodeURL, "/")+"/v1/attestation", bytes.NewReader(body))
	if err != nil {
		return res, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	out, err := client.Do(req)
	if err != nil {
		return res, err
	}
	defer func() { _ = out.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(out.Body, 1<<20))
	if err != nil {
		return res, err
	}
	if out.StatusCode != http.StatusOK {
		return res, fmt.Errorf("node: status %d: %s", out.StatusCode, bytes.TrimSpace(raw))
	}
	return res, json.Unmarshal(raw, &res)
}
