// Copyright Jetstack Ltd. See LICENSE for details.
package authn

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

// TestNotBeforeLeeway pins the clock-skew window the upstream OIDC verifier
// applies to the nbf claim. go-oidc v3 (used by k8s.io/apiserver since v0.38)
// accepts a token up to 5 minutes before its nbf time. go-oidc v2 accepted 1
// minute. A change of this window changes which tokens the proxy accepts.
func TestNotBeforeLeeway(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	jwks := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}}

	mux := http.NewServeMux()
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                srv.URL,
			"jwks_uri":                              srv.URL + "/keys",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jwks)
	})

	caFile := filepath.Join(t.TempDir(), "ca.pem")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatalf("write CA: %v", err)
	}

	tokenAuth, _, err := Build(Config{Issuer: IssuerConfig{
		URL:           srv.URL,
		ClientID:      "my-client",
		CAFile:        caFile,
		UsernameClaim: "email",
		SigningAlgs:   []string{"RS256"},
	}}, discardLogger())
	if err != nil {
		t.Fatalf("Build(): %v", err)
	}

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key},
		(&jose.SignerOptions{}).WithHeader("kid", "k1"))
	if err != nil {
		t.Fatalf("new signer: %v", err)
	}
	token := func(nbf time.Time) string {
		payload, _ := json.Marshal(map[string]any{
			"iss":   srv.URL,
			"aud":   "my-client",
			"email": "user@example.com",
			"exp":   time.Now().Add(time.Hour).Unix(),
			"nbf":   nbf.Unix(),
		})
		jws, err := signer.Sign(payload)
		if err != nil {
			t.Fatalf("sign: %v", err)
		}
		s, err := jws.CompactSerialize()
		if err != nil {
			t.Fatalf("serialize: %v", err)
		}
		return s
	}

	// The authenticator fetches the discovery document in the background.
	authenticate := func(t *testing.T, tok string) (bool, error) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for {
			_, ok, err := tokenAuth.AuthenticateToken(context.Background(), tok)
			if err == nil || !strings.Contains(err.Error(), "not initialized") || time.Now().After(deadline) {
				return ok, err
			}
			time.Sleep(50 * time.Millisecond)
		}
	}

	tests := []struct {
		name   string
		nbf    time.Duration
		wantOK bool
	}{
		{name: "nbf 4 minutes ahead is inside the leeway", nbf: 4 * time.Minute, wantOK: true},
		{name: "nbf 6 minutes ahead is outside the leeway", nbf: 6 * time.Minute, wantOK: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ok, err := authenticate(t, token(time.Now().Add(tc.nbf)))
			if ok != tc.wantOK {
				t.Fatalf("AuthenticateToken() ok = %v, want %v (err: %v)", ok, tc.wantOK, err)
			}
			if !tc.wantOK && (err == nil || !strings.Contains(err.Error(), "nbf")) {
				t.Fatalf("AuthenticateToken() err = %v, want an nbf error", err)
			}
		})
	}
}
