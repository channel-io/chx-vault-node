package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// sidecar asks the ACI attestation sidecar (confidential-sidecar-containers "skr") for an MAA token.
// The sidecar puts SHA-256(runtime data) into the SEV-SNP report, and MAA returns the JSON in x-ms-runtime.
type sidecar struct {
	url  string
	maa  string
	http *http.Client
}

func (s *sidecar) Attest(ctx context.Context, runtimeData []byte) (string, error) {
	body, err := json.Marshal(map[string]string{"maa_endpoint": s.maa, "runtime_data": base64.StdEncoding.EncodeToString(runtimeData)})
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := s.http.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = res.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return "", err
	}
	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("attestation sidecar: status %d", res.StatusCode)
	}
	var out struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || out.Token == "" {
		return "", errors.New("attestation sidecar: no token")
	}
	return out.Token, nil
}

// blobLog writes entries to the country's WORM Blob container with a create-only SAS URL.
// If-None-Match makes a second write to the same name fail, and the container's immutability policy
// keeps stored entries. shortcut: a SAS until the node gets a managed identity with a data role.
type blobLog struct {
	base  *url.URL
	query string
	http  *http.Client
}

func newBlobLog(containerURL string, client *http.Client) (*blobLog, error) {
	u, err := url.Parse(containerURL)
	if err != nil || u.Scheme != "https" || u.RawQuery == "" {
		return nil, errors.New("CHX_VAULT_LOG_URL must be an https container URL with a SAS")
	}
	q := u.RawQuery
	u.RawQuery = ""
	u.Path = strings.TrimRight(u.Path, "/")
	return &blobLog{base: u, query: q, http: client}, nil
}

func (b *blobLog) Put(ctx context.Context, name string, body []byte) error {
	target := *b.base
	target.Path += "/" + name
	target.RawQuery = b.query
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, target.String(), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("x-ms-version", "2023-11-03")
	req.Header.Set("x-ms-blob-type", "BlockBlob")
	req.Header.Set("If-None-Match", "*")
	req.Header.Set("Content-Type", "application/json")
	res, err := b.http.Do(req)
	if err != nil {
		// Do not wrap: the error text holds the URL and its SAS.
		return errors.New("log write failed")
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 64<<10))
	_ = res.Body.Close()
	if res.StatusCode != http.StatusCreated {
		return fmt.Errorf("log write: status %d", res.StatusCode)
	}
	return nil
}
