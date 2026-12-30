// Package oidctest is a minimal in-process OpenID Connect provider for tests:
// discovery, JWKS, an authorization step driven from Go, and a token
// endpoint that enforces PKCE (S256) and client authentication. It signs ID
// tokens with RS256. It is not a real provider; it exists so the OIDC client
// can be tested, including against tampered tokens, without Dex.
package oidctest

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"time"
)

// User is an account at the fake provider.
type User struct {
	Subject, Email, Name string
	EmailVerified        bool
	Groups               []string
}

// Provider is the fake provider. Set Mutate to tamper with ID token claims
// before signing.
type Provider struct {
	URL                    string
	ClientID, ClientSecret string
	Now                    func() time.Time
	Mutate                 func(claims map[string]any)

	srv   *httptest.Server
	key   *rsa.PrivateKey
	mu    sync.Mutex
	codes map[string]pending
	// TokenRequests counts calls to the token endpoint.
	TokenRequests int
}

type pending struct {
	user                       User
	challenge, nonce, redirect string
}

// New starts a provider; Close it when done.
func New(clientID, clientSecret string) *Provider {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	p := &Provider{ClientID: clientID, ClientSecret: clientSecret, Now: time.Now, key: key, codes: map[string]pending{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", p.discovery)
	mux.HandleFunc("GET /keys", p.jwks)
	mux.HandleFunc("POST /token", p.token)
	p.srv = httptest.NewServer(mux)
	p.URL = p.srv.URL
	return p
}

// Close stops the provider.
func (p *Provider) Close() { p.srv.Close() }

// b64 is the encoding that tokens use.
func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// writeJSON sends v as JSON.
func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

// discovery tells a client where the other addresses are.
func (p *Provider) discovery(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, map[string]any{
		"issuer": p.URL, "authorization_endpoint": p.URL + "/auth", "token_endpoint": p.URL + "/token",
		"jwks_uri": p.URL + "/keys", "response_types_supported": []string{"code"},
		"subject_types_supported": []string{"public"}, "id_token_signing_alg_values_supported": []string{"RS256"},
		"code_challenge_methods_supported": []string{"S256"},
	})
}

// jwks hands out the public key.
func (p *Provider) jwks(w http.ResponseWriter, _ *http.Request) {
	pub := p.key.PublicKey
	writeJSON(w, 200, map[string]any{"keys": []map[string]any{{
		"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "test",
		"n": b64(pub.N.Bytes()), "e": b64(big.NewInt(int64(pub.E)).Bytes()),
	}}})
}

// Authorize plays the browser + login page: it checks the authorization URL
// the client built and returns the callback query (code and state) for u.
func (p *Provider) Authorize(authURL string, u User) (url.Values, error) {
	au, err := url.Parse(authURL)
	if err != nil {
		return nil, err
	}
	q := au.Query()
	switch {
	case q.Get("client_id") != p.ClientID:
		return nil, errors.New("oidctest: wrong client_id")
	case q.Get("response_type") != "code":
		return nil, errors.New("oidctest: response_type is not code")
	case q.Get("code_challenge") == "" || q.Get("code_challenge_method") != "S256":
		return nil, errors.New("oidctest: PKCE S256 challenge missing")
	case q.Get("state") == "" || q.Get("nonce") == "":
		return nil, errors.New("oidctest: state or nonce missing")
	}
	code := b64(randBytes())
	p.mu.Lock()
	p.codes[code] = pending{user: u, challenge: q.Get("code_challenge"), nonce: q.Get("nonce"), redirect: q.Get("redirect_uri")}
	p.mu.Unlock()
	return url.Values{"code": {code}, "state": {q.Get("state")}}, nil
}

// randBytes returns 32 random bytes.
func randBytes() []byte {
	b := make([]byte, 16)
	rand.Read(b)
	return b
}

// token exchanges a code for a signed token, and cheats in the way the test
// asked for.
func (p *Provider) token(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	p.TokenRequests++
	p.mu.Unlock()
	if err := r.ParseForm(); err != nil {
		writeJSON(w, 400, map[string]string{"error": "invalid_request"})
		return
	}
	id, secret, ok := r.BasicAuth()
	if !ok {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	if id != p.ClientID || secret != p.ClientSecret {
		writeJSON(w, 401, map[string]string{"error": "invalid_client"})
		return
	}
	code := r.PostForm.Get("code")
	p.mu.Lock()
	pd, ok := p.codes[code]
	delete(p.codes, code) // single use
	p.mu.Unlock()
	if !ok || r.PostForm.Get("grant_type") != "authorization_code" || r.PostForm.Get("redirect_uri") != pd.redirect {
		writeJSON(w, 400, map[string]string{"error": "invalid_grant"})
		return
	}
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if b64(sum[:]) != pd.challenge {
		writeJSON(w, 400, map[string]string{"error": "invalid_grant", "error_description": "PKCE verifier mismatch"})
		return
	}
	now := p.Now()
	claims := map[string]any{
		"iss": p.URL, "sub": pd.user.Subject, "aud": p.ClientID, "nonce": pd.nonce,
		"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
		"email": pd.user.Email, "email_verified": pd.user.EmailVerified, "name": pd.user.Name, "groups": pd.user.Groups,
	}
	if p.Mutate != nil {
		p.Mutate(claims)
	}
	writeJSON(w, 200, map[string]any{"access_token": "at-" + code, "token_type": "Bearer", "expires_in": 3600,
		"id_token": p.sign(claims)})
}

// sign makes a signed token from claims.
func (p *Provider) sign(claims map[string]any) string {
	h, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": "test"})
	c, _ := json.Marshal(claims)
	in := b64(h) + "." + b64(c)
	sum := sha256.Sum256([]byte(in))
	sig, err := rsa.SignPKCS1v15(rand.Reader, p.key, crypto.SHA256, sum[:])
	if err != nil {
		panic(err)
	}
	return in + "." + b64(sig)
}
