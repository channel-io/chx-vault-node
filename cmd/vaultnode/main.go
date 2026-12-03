// Command vaultnode runs one Vault node inside an ACI confidential container (docs/protocol.md).
// It makes its seal and sign keys at boot and never writes them out. A restart is a new node with no grants.
// It trusts no caller: grants open only with the node seal key, and every release is logged first.
package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

// secretDir is the secret volume: token, log-url (container URL with a create-only SAS), tls.crt, tls.key.
const secretDir = "/etc/vaultnode"

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	// Plain settings are environment variables, so the CCE policy pins them. Secrets come from a secret
	// volume, whose contents the policy does not pin: changing them does not change the policy hash.
	maa := os.Getenv("CHX_VAULT_MAA_ENDPOINT")
	if maa == "" {
		logger.Error("vaultnode: missing CHX_VAULT_MAA_ENDPOINT")
		os.Exit(1)
	}
	secret := func(name string) string {
		raw, err := os.ReadFile(secretDir + "/" + name)
		if err != nil || len(bytes.TrimSpace(raw)) == 0 {
			logger.Error("vaultnode: missing secret", "name", name)
			os.Exit(1)
		}
		return string(bytes.TrimSpace(raw))
	}
	token, logURL := secret("token"), secret("log-url")
	client := &http.Client{Timeout: 15 * time.Second}
	logs, err := newBlobLog(logURL, client)
	if err != nil {
		logger.Error("vaultnode: log url", "err", err)
		os.Exit(1)
	}
	n, err := newNode(&sidecar{url: "http://localhost:8080/attest/maa", maa: maa, http: client}, logs, time.Now)
	if err != nil {
		logger.Error("vaultnode: keys", "err", err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				n.Sweep(ctx)
			}
		}
	}()
	// TLS keeps the bearer token and sealed items off the network. The certificate comes from a secret
	// volume the operator sees; that is fine because the node never trusts its caller anyway.
	srv := &http.Server{
		Addr: ":8443", Handler: handler(n, token, logger), TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13},
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	}()
	logger.Info("vaultnode: started", "nodeId", n.id)
	if err := srv.ListenAndServeTLS(secretDir+"/tls.crt", secretDir+"/tls.key"); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Error("vaultnode: serve", "err", err)
		os.Exit(1)
	}
}

// handler serves the /v1 API. The bearer token only keeps strangers out; the node decides by envelopes and keys.
func handler(n *node, token string, logger *slog.Logger) http.Handler {
	mux := http.NewServeMux()
	route := func(path string, do func(context.Context, json.RawMessage) (any, error)) {
		mux.HandleFunc("POST "+path, func(w http.ResponseWriter, r *http.Request) {
			if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+token)) != 1 {
				writeError(w, &nodeError{401, "unauthorized"})
				return
			}
			var raw json.RawMessage
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&raw); err != nil {
				writeError(w, errBadRequest)
				return
			}
			out, err := do(r.Context(), raw)
			if err != nil {
				var ne *nodeError
				if !errors.As(err, &ne) {
					// Never log request bodies; they carry sealed values.
					logger.Error("vaultnode: request failed", "path", path, "err", err)
					ne = &nodeError{500, "internal"}
				}
				writeError(w, ne)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(out)
		})
	}
	route("/v1/attestation", func(ctx context.Context, raw json.RawMessage) (any, error) {
		var q struct {
			Nonce []byte `json:"nonce"`
		}
		if json.Unmarshal(raw, &q) != nil {
			return nil, errBadRequest
		}
		return n.Attestation(ctx, q.Nonce)
	})
	route("/v1/grant", func(ctx context.Context, raw json.RawMessage) (any, error) {
		var q grantRequest
		if json.Unmarshal(raw, &q) != nil {
			return nil, errBadRequest
		}
		return n.Grant(ctx, q)
	})
	route("/v1/revoke", func(ctx context.Context, raw json.RawMessage) (any, error) {
		var q revokeRequest
		if json.Unmarshal(raw, &q) != nil {
			return nil, errBadRequest
		}
		return n.Revoke(ctx, q)
	})
	route("/v1/release", func(ctx context.Context, raw json.RawMessage) (any, error) {
		var q releaseRequest
		if json.Unmarshal(raw, &q) != nil {
			return nil, errBadRequest
		}
		return n.Release(ctx, q)
	})
	return mux
}

func writeError(w http.ResponseWriter, e *nodeError) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(e.status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": e.name})
}
