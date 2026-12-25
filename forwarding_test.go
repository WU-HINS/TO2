package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const clientRedirect = "https://client.example.com/callback/abc"

type env struct {
	gateway  *httptest.Server
	upstream *httptest.Server
	route    string
	server   *Server
	pub      any
	mu       sync.Mutex
	seen     []url.Values
}

func newEnv(t testing.TB, mappingTemplate string) *env {
	t.Helper()

	e := &env{route: "tr_1"}

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = r.ParseForm()

		switch r.URL.Path {
		case "/token":
			clone := url.Values{}
			for key, values := range r.Form {
				clone[key] = append([]string(nil), values...)
			}
			e.mu.Lock()
			e.seen = append(e.seen, clone)
			e.mu.Unlock()

			switch r.Form.Get("grant_type") {
			case "authorization_code":
				if r.Form.Get("code") != "good-code" {
					w.WriteHeader(http.StatusBadRequest)
					_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"bad code"}`))

					return
				}
				_, _ = w.Write([]byte(`{"access_token":"UP-AT-1","refresh_token":"UP-RT-1","id_token":"UP.ID.TOKEN","token_type":"Bearer","expires_in":1800,"scope":"profile"}`))
			case "refresh_token":
				if r.Form.Get("refresh_token") != "UP-RT-1" {
					w.WriteHeader(http.StatusBadRequest)
					_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))

					return
				}
				_, _ = w.Write([]byte(`{"access_token":"UP-AT-2","refresh_token":"UP-RT-2","id_token":"UP.ID.TOKEN.2","token_type":"Bearer","expires_in":1800}`))
			}

		case "/nulltoken": // OIDC token with explicit null optionals
			_, _ = w.Write([]byte(`{"id_token":"UP.ID.TOKEN","access_token":"UP-AT-1","refresh_token":null,"expires_in":null,"token_type":null,"scope":null}`))

		case "/afdian/token": // envelope shape, no access_token at all
			if r.Form.Get("code") != "good-code" {
				_, _ = w.Write([]byte(`{"ec":400,"data":{"error":"invalid_grant"}}`))

				return
			}
			_, _ = w.Write([]byte(`{"ec":200,"em":"ok","data":{"user_id":"u-1","name":"nick","avatar":"https://cdn/a.png"}}`))

		case "/userinfo":
			if r.Header.Get("Authorization") != "Bearer UP-AT-1" && r.Header.Get("Authorization") != "Bearer UP-AT-2" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"invalid_token"}`))

				return
			}
			_, _ = w.Write([]byte(`{"id":"u-1","username":"nick","avatar":"https://cdn/a.png","email":"a@b.c"}`))

		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(upstream.Close)
	e.upstream = upstream

	mappings := strings.ReplaceAll(mappingTemplate, "#UP#", upstream.URL)

	t.Setenv("ADAPTER_ISSUER", "https://gw.example.com")
	t.Setenv("ADAPTER_REDIRECT_PREFIXES", "https://client.example.com/callback/")
	t.Setenv("ADAPTER_MAPPINGS", mappings)
	t.Setenv("ADAPTER_BUNDLED", "0")

	cfg, err := LoadConfigFromEnv()
	if err != nil {
		t.Fatalf("config: %v", err)
	}

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	sign, err := newSigner(key, "test-kid")
	if err != nil {
		t.Fatalf("signer: %v", err)
	}

	server, err := NewServer(cfg, sign)
	if err != nil {
		t.Fatalf("server: %v", err)
	}

	gateway := httptest.NewServer(server.Handler())
	t.Cleanup(gateway.Close)
	e.gateway = gateway
	e.server = server
	e.pub = key.Public()

	return e
}

// loadEnv builds the config without starting a server.
func loadEnv(t *testing.T, mapping, _ string) (*Config, error) {
	t.Helper()

	t.Setenv("ADAPTER_ISSUER", "https://gw.example.com")
	t.Setenv("ADAPTER_REDIRECT_PREFIXES", "https://client.example.com/callback/")
	t.Setenv("ADAPTER_MAPPINGS", mapping)
	t.Setenv("ADAPTER_BUNDLED", "0")
	t.Setenv("ADAPTER_ROUTE_INDEX", filepath.Join(t.TempDir(), "routes.json"))

	return LoadConfigFromEnv()
}

func noRedirect() *http.Client {
	return &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
}

const mappingTemplate = `{"tr_1":{
  "client":{"id":"upstream-client"},
  "authorize":{"url":"#UP#/auth","scope":"profile"},
  "token":{"url":"#UP#/token"},
  "profile":{"userInfo":{"url":"#UP#/userinfo"},"fields":{"sub":"id"}},
  "profiles":["oauth2"]
}}`

// authorize performs the browser leg and returns the redirect + session.
func (e *env) authorize(t *testing.T, extra string) (*url.URL, *http.Cookie) {
	t.Helper()

	target := e.gateway.URL + "/" + e.route + "/authorize?response_type=code&client_id=logto" +
		"&redirect_uri=" + url.QueryEscape(clientRedirect) + "&state=st-1" + extra

	resp, err := noRedirect().Get(target)
	if err != nil {
		t.Fatalf("authorize: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusFound {
		t.Fatalf("authorize status = %d", resp.StatusCode)
	}

	location, _ := url.Parse(resp.Header.Get("Location"))

	var session *http.Cookie
	for _, cookie := range resp.Cookies() {
		if strings.HasPrefix(cookie.Name, sessionCookie) {
			session = cookie
		}
	}
	if session == nil {
		t.Fatal("no session cookie")
	}

	return location, session
}

// code runs authorize + callback and returns the gateway's own code.
func (e *env) code(t *testing.T, extra string) string {
	t.Helper()

	location, session := e.authorize(t, extra)

	req, _ := http.NewRequest(http.MethodGet,
		e.gateway.URL+"/"+e.route+"/callback?code=good-code&state="+url.QueryEscape(location.Query().Get("state")), nil)
	req.AddCookie(session)

	resp, err := noRedirect().Do(req)
	if err != nil {
		t.Fatalf("callback: %v", err)
	}
	defer resp.Body.Close()

	target, _ := url.Parse(resp.Header.Get("Location"))
	if target == nil || target.Query().Get("code") == "" {
		t.Fatalf("callback did not return a code: %v", resp.Header.Get("Location"))
	}

	return target.Query().Get("code")
}

func (e *env) exchange(t *testing.T, form url.Values) (map[string]any, int) {
	t.Helper()

	resp, err := http.PostForm(e.gateway.URL+"/token", form)
	if err != nil {
		t.Fatalf("token: %v", err)
	}
	defer resp.Body.Close()

	var payload map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&payload)

	return payload, resp.StatusCode
}

func tokenForm(code string) url.Values {
	return url.Values{
		"grant_type": {"authorization_code"}, "code": {code},
		"redirect_uri": {clientRedirect}, "client_id": {"logto"}, "client_secret": {"logto-secret"},
	}
}

func TestAuthorizeTranslatesCredentials(t *testing.T) {
	e := newEnv(t, mappingTemplate)

	location, _ := e.authorize(t, "&scope=custom+scope")
	query := location.Query()

	if got := query.Get("client_id"); got != "logto" {
		t.Fatalf("upstream client_id = %q, want the caller's value forwarded verbatim", got)
	}
	if got := query.Get("redirect_uri"); got != "https://gw.example.com/tr_1/callback" {
		t.Fatalf("upstream redirect_uri = %q", got)
	}
	if got := query.Get("scope"); got != "custom scope" {
		t.Fatalf("scope = %q, want the requested one", got)
	}
	if query.Get("nonce") != "" {
		t.Fatal("nonce must not be forwarded")
	}
	if query.Get("state") == "" {
		t.Fatal("state missing")
	}
}

func TestTokenIsRelayedVerbatim(t *testing.T) {
	e := newEnv(t, mappingTemplate)

	payload, status := e.exchange(t, tokenForm(e.code(t, "")))
	if status != http.StatusOK {
		t.Fatalf("status = %d payload=%v", status, payload)
	}

	if _, has := payload["id_token"]; has {
		t.Fatalf("oauth2 profile must strip the upstream id_token: %v", payload)
	}
	if payload["access_token"] != "UP-AT-1" ||
		payload["refresh_token"] != "UP-RT-1" || payload["scope"] != "profile" {
		t.Fatalf("token response was modified: %v", payload)
	}
}

func TestUpstreamSeesTranslatedClientCredentials(t *testing.T) {
	e := newEnv(t, mappingTemplate)

	if _, status := e.exchange(t, tokenForm(e.code(t, ""))); status != http.StatusOK {
		t.Fatalf("status = %d", status)
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	if len(e.seen) != 1 {
		t.Fatalf("upstream token calls = %d", len(e.seen))
	}
	seen := e.seen[0]

	if got := seen.Get("redirect_uri"); got != "https://gw.example.com/tr_1/callback" {
		t.Fatalf("upstream saw redirect_uri %q, want the gateway callback", got)
	}
	if got := seen.Get("client_id"); got != "logto" {
		t.Fatalf("upstream saw client_id %q, want the caller's value", got)
	}
	if got := seen.Get("client_secret"); got != "logto-secret" {
		t.Fatalf("upstream saw client_secret %q, want the caller's value", got)
	}
}

func TestCredentialsAreForwardedNotVerified(t *testing.T) {
	e := newEnv(t, mappingTemplate)

	form := tokenForm(e.code(t, ""))
	form.Set("client_secret", "wrong")

	// The gateway holds no credentials: it forwards and lets the provider decide.
	payload, status := e.exchange(t, form)
	if status != http.StatusOK && status != http.StatusBadRequest {
		t.Fatalf("unexpected status %d %v", status, payload)
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	if len(e.seen) == 0 || e.seen[0].Get("client_secret") != "wrong" {
		t.Fatalf("credentials were not forwarded verbatim: %v", e.seen)
	}
}

func TestRefreshIsForwarded(t *testing.T) {
	e := newEnv(t, mappingTemplate)

	first, status := e.exchange(t, tokenForm(e.code(t, "")))
	if status != http.StatusOK {
		t.Fatalf("status = %d", status)
	}

	second, status := e.exchange(t, url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {first["refresh_token"].(string)},
		"client_id": {"logto"}, "client_secret": {"logto-secret"},
	})
	if status != http.StatusOK {
		t.Fatalf("refresh status = %d payload=%v", status, second)
	}
	if second["access_token"] != "UP-AT-2" {
		t.Fatalf("refresh response was modified: %v", second)
	}
	if _, has := second["id_token"]; has {
		t.Fatalf("oauth2 profile must strip the upstream id_token on refresh: %v", second)
	}
}

func TestUserInfoIsProxied(t *testing.T) {
	e := newEnv(t, mappingTemplate)

	if _, status := e.exchange(t, tokenForm(e.code(t, ""))); status != http.StatusOK {
		t.Fatalf("status = %d", status)
	}

	req, _ := http.NewRequest(http.MethodGet, e.gateway.URL+"/userinfo", nil)
	req.Header.Set("Authorization", "Bearer UP-AT-1")

	userResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("userinfo: %v", err)
	}
	defer userResp.Body.Close()

	var profile map[string]any
	_ = json.NewDecoder(userResp.Body).Decode(&profile)

	if profile["username"] != "nick" || profile["id"] != "u-1" || profile["email"] != "a@b.c" {
		t.Fatalf("userinfo was modified: %v", profile)
	}
}

func TestUserDataAlias(t *testing.T) {
	e := newEnv(t, mappingTemplate)

	if _, status := e.exchange(t, tokenForm(e.code(t, ""))); status != http.StatusOK {
		t.Fatalf("status = %d", status)
	}

	req, _ := http.NewRequest(http.MethodGet, e.gateway.URL+"/userdata", nil)
	req.Header.Set("Authorization", "Bearer UP-AT-1")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("userdata: %v", err)
	}
	defer resp.Body.Close()

	var profile map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&profile)

	if profile["sub"] != "u-1" || profile["username"] != "nick" {
		t.Fatalf("userdata = %v", profile)
	}
}

func TestPKCE(t *testing.T) {
	e := newEnv(t, mappingTemplate)
	verifier := "a-very-long-code-verifier-1234567890"
	code := e.code(t, "&code_challenge="+pkceS256(verifier)+"&code_challenge_method=S256")

	form := tokenForm(code)

	payload, status := e.exchange(t, form)
	if status != http.StatusBadRequest || payload["error"] != "invalid_request" {
		t.Fatalf("missing verifier = %d %v", status, payload)
	}

	form.Set("code_verifier", "wrong")
	payload, status = e.exchange(t, form)
	if status != http.StatusBadRequest || payload["error"] != "invalid_grant" {
		t.Fatalf("wrong verifier = %d %v", status, payload)
	}

	form.Set("code_verifier", verifier)
	payload, status = e.exchange(t, form)
	if status != http.StatusOK {
		t.Fatalf("correct verifier = %d %v", status, payload)
	}
}

func TestStateMismatchIsRejected(t *testing.T) {
	e := newEnv(t, mappingTemplate)

	_, session := e.authorize(t, "")

	req, _ := http.NewRequest(http.MethodGet, e.gateway.URL+"/tr_1/callback?code=good-code&state=forged", nil)
	req.AddCookie(session)

	resp, err := noRedirect().Do(req)
	if err != nil {
		t.Fatalf("callback: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("forged state status = %d", resp.StatusCode)
	}
}

func TestRedirectAllowlist(t *testing.T) {
	e := newEnv(t, mappingTemplate)

	for _, redirect := range []string{
		"https://client.example.com.evil/callback/x",
		"https://client.example.com/callback/../admin",
		"http://client.example.com/callback/x",
	} {
		resp, err := noRedirect().Get(e.gateway.URL + "/tr_1/authorize?response_type=code&client_id=logto&redirect_uri=" + url.QueryEscape(redirect))
		if err != nil {
			t.Fatalf("authorize: %v", err)
		}
		resp.Body.Close()

		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("redirect %q accepted (status %d)", redirect, resp.StatusCode)
		}
	}
}

func TestAdapterDefinedHandleForTokenlessProvider(t *testing.T) {

	e := newEnv(t, `{"af_1":{
	  "client":{"id":"af-client"},
	  "authorize":{"url":"#UP#/auth","scope":"basic"},
	  "token":{"url":"#UP#/afdian/token"},
	  "profile":{"source":"token","path":"data","cacheTtlSeconds":60,"fields":{"sub":"user_id"}}
	}}`)

	e.route = "af_1"

	payload, status := e.exchange(t, tokenForm(e.code(t, "")))
	if status != http.StatusOK {
		t.Fatalf("status = %d payload=%v", status, payload)
	}

	handle, _ := payload["access_token"].(string)
	if handle == "" || handle == "UP-AT-1" {
		t.Fatalf("expected an adapter-issued opaque handle, got %v", payload)
	}
	if _, ok := payload["id_token"]; ok {
		t.Fatal("the adapter must not mint an id_token")
	}
	if _, ok := payload["refresh_token"]; ok {
		t.Fatal("the adapter must not invent a refresh token")
	}

	req, _ := http.NewRequest(http.MethodGet, e.gateway.URL+"/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+handle)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("userinfo: %v", err)
	}
	defer resp.Body.Close()

	var profile map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&profile)

	// verbatim: the data object exactly as the provider returned it
	if profile["user_id"] != "u-1" || profile["name"] != "nick" || profile["avatar"] != "https://cdn/a.png" {
		t.Fatalf("cached profile was modified: %v", profile)
	}
	if _, ok := profile["ec"]; ok {
		t.Fatal("the envelope leaked into the cached profile")
	}
}

func TestAdapterHandleExpires(t *testing.T) {

	e := newEnv(t, `{"af_1":{
	  "client":{"id":"af-client"},
	  "authorize":{"url":"#UP#/auth"},
	  "token":{"url":"#UP#/afdian/token"},
	  "profile":{"source":"token","path":"data","cacheTtlSeconds":1,"fields":{"sub":"user_id"}}
	}}`)

	e.route = "af_1"

	payload, status := e.exchange(t, tokenForm(e.code(t, "")))
	if status != http.StatusOK {
		t.Fatalf("status = %d", status)
	}

	time.Sleep(1200 * time.Millisecond)

	req, _ := http.NewRequest(http.MethodGet, e.gateway.URL+"/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+payload["access_token"].(string))

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("userinfo: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expired handle status = %d, want 401", resp.StatusCode)
	}
}

func TestRuntimeRecomposition(t *testing.T) {

	e := newEnv(t, `{"af_1":{
	  "client":{"id":"af-client"},
	  "authorize":{"url":"#UP#/auth"},
	  "token":{"url":"#UP#/afdian/token"},
	  "profile":{"source":"token","path":"data","cacheTtlSeconds":60,"fields":{"sub":"user_id"}}
	}}`)
	e.route = "af_1"

	payload, status := e.exchange(t, tokenForm(e.code(t, "")))
	if status != http.StatusOK {
		t.Fatalf("status = %d", status)
	}

	req, _ := http.NewRequest(http.MethodGet, e.gateway.URL+"/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+payload["access_token"].(string))

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("userinfo: %v", err)
	}
	defer resp.Body.Close()

	var profile map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&profile)

	// sub is mapped; the rest of the B document is passed through untouched
	if profile["sub"] != "u-1" {
		t.Fatalf("sub = %v, want the mapped user_id", profile["sub"])
	}
	if profile["name"] != "nick" || profile["avatar"] != "https://cdn/a.png" {
		t.Fatalf("B fields must pass through: %v", profile)
	}
}

func TestRuntimeRecompositionOnPassthrough(t *testing.T) {
	e := newEnv(t, `{"tr_1":{
	  "client":{"id":"upstream-client"},
	  "authorize":{"url":"#UP#/auth"},
	  "token":{"url":"#UP#/token"},
	  "profile":{"userInfo":{"url":"#UP#/userinfo"},"fields":{"sub":"id"}}
	}}`)

	if _, status := e.exchange(t, tokenForm(e.code(t, ""))); status != http.StatusOK {
		t.Fatalf("status = %d", status)
	}

	req, _ := http.NewRequest(http.MethodGet, e.gateway.URL+"/userinfo", nil)
	req.Header.Set("Authorization", "Bearer UP-AT-1")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("userinfo: %v", err)
	}
	defer resp.Body.Close()

	var profile map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&profile)

	if profile["sub"] != "u-1" {
		t.Fatalf("sub = %v", profile["sub"])
	}
	if profile["username"] != "nick" || profile["email"] != "a@b.c" {
		t.Fatalf("B fields must pass through: %v", profile)
	}
}

// verifyJWT checks the ES256/RS256 signature and returns the claims.
func verifyJWT(t *testing.T, token string, pub any) map[string]any {
	t.Helper()

	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("token has %d parts", len(parts))
	}

	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatalf("decode signature: %v", err)
	}

	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))

	switch key := pub.(type) {
	case *rsa.PublicKey:
		if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], signature); err != nil {
			t.Fatalf("RS256 invalid: %v", err)
		}
	case *ecdsa.PublicKey:
		if len(signature) != 64 {
			t.Fatalf("ES256 signature length = %d, want 64", len(signature))
		}
		if !ecdsa.Verify(key, digest[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])) {
			t.Fatal("ES256 invalid")
		}
	}

	payload, _ := base64.RawURLEncoding.DecodeString(parts[1])

	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatalf("claims: %v", err)
	}

	return claims
}

func TestOIDCWrappingKeepsTokensAndAddsIDToken(t *testing.T) {

	e := newEnv(t, `{"oidc_1":{
	  "client":{"id":"upstream-client"},
	  "authorize":{"url":"#UP#/auth"},
	  "token":{"url":"#UP#/token"},
	  "profiles":["oidc"],
	  "profile":{"userInfo":{"url":"#UP#/userinfo"},"fields":{"sub":"id","name":"username"}}
	}}`)

	e.route = "oidc_1"
	payload, status := e.exchange(t, tokenForm(e.code(t, "&nonce=n-1")))
	if status != http.StatusOK {
		t.Fatalf("status = %d payload=%v", status, payload)
	}

	// O2O2 tokens survive untouched
	if payload["access_token"] != "UP-AT-1" || payload["refresh_token"] != "UP-RT-1" {
		t.Fatalf("upstream tokens were altered: %v", payload)
	}

	idToken, _ := payload["id_token"].(string)
	if idToken == "" {
		t.Fatal("oidc mode must wrap an id_token")
	}

	claims := verifyJWT(t, idToken, e.pub)

	expected := map[string]string{
		"sub": "u-1", "username": "nick", "aud": "logto",
		"iss": "https://gw.example.com/oidc_1/oidc", "nonce": "n-1",
	}
	for key, want := range expected {
		if got, _ := claims[key].(string); got != want {
			t.Errorf("claim %s = %q, want %q", key, got, want)
		}
	}
}

func TestOIDCDiscoveryAndJWKS(t *testing.T) {

	e := newEnv(t, `{"oidc_1":{
	  "client":{"id":"up"},
	  "authorize":{"url":"#UP#/auth"},
	  "token":{"url":"#UP#/token"},
	  "profiles":["oidc"],
	  "profile":{"userInfo":{"url":"#UP#/userinfo"},"fields":{"sub":"id"}}
	}}`)

	resp, err := http.Get(e.gateway.URL + "/oidc_1/.well-known/openid-configuration")
	if err != nil {
		t.Fatalf("discovery: %v", err)
	}
	defer resp.Body.Close()

	var document map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&document)

	if document["jwks_uri"] != "https://gw.example.com/jwks.json" {
		t.Fatalf("jwks_uri = %v", document["jwks_uri"])
	}
	if fmt.Sprintf("%v", document["id_token_signing_alg_values_supported"]) != "[ES256]" {
		t.Fatalf("algs = %v", document["id_token_signing_alg_values_supported"])
	}

	jwksResp, err := http.Get(e.gateway.URL + "/jwks.json")
	if err != nil {
		t.Fatalf("jwks: %v", err)
	}
	defer jwksResp.Body.Close()

	var jwks map[string]any
	_ = json.NewDecoder(jwksResp.Body).Decode(&jwks)

	keys, _ := jwks["keys"].([]any)
	if len(keys) != 1 {
		t.Fatalf("keys = %v", jwks["keys"])
	}
	if keys[0].(map[string]any)["alg"] != "ES256" {
		t.Fatalf("key = %v", keys[0])
	}
}

func TestTranslateModeHasNoJWKS(t *testing.T) {
	e := newEnv(t, mappingTemplate)

	resp, err := http.Get(e.gateway.URL + "/jwks.json")
	if err != nil {
		t.Fatalf("jwks: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("translate-only deployment must not expose jwks, got %d", resp.StatusCode)
	}

	discovery, err := http.Get(e.gateway.URL + "/tr_1/.well-known/openid-configuration")
	if err != nil {
		t.Fatalf("discovery: %v", err)
	}
	defer discovery.Body.Close()

	var document map[string]any
	_ = json.NewDecoder(discovery.Body).Decode(&document)

	if _, ok := document["jwks_uri"]; ok {
		t.Fatal("translate mode must not advertise jwks_uri")
	}
}

func TestEphemeralSignerIsFreshPerBoot(t *testing.T) {
	first, err := newEphemeralSigner()
	if err != nil {
		t.Fatalf("signer: %v", err)
	}

	second, err := newEphemeralSigner()
	if err != nil {
		t.Fatalf("signer: %v", err)
	}

	if first.kid == second.kid {
		t.Fatal("ephemeral keys must get a new kid on every boot, otherwise clients keep a stale JWKS cache")
	}
	if first.Algorithm() != "ES384" {
		t.Fatalf("alg = %s", first.Algorithm())
	}

	token, err := first.sign(map[string]any{"sub": "u"})
	if err != nil {
		t.Fatalf("sign: %v", err)
	}

	parts := strings.Split(token, ".")
	signature, _ := base64.RawURLEncoding.DecodeString(parts[2])
	if len(signature) != 96 {
		t.Fatalf("ES384 signature length = %d, want 96", len(signature))
	}

	jwk := first.jwks()["keys"].([]map[string]any)[0]
	if jwk["crv"] != "P-384" || jwk["alg"] != "ES384" {
		t.Fatalf("jwk = %v", jwk)
	}

	// nothing on disk: the signer holds the key in memory only
	if _, err := os.Stat("oauth2-adapter-keys.json"); err == nil {
		t.Fatal("no keystore file should be written")
	}
}

func TestSubMustBeDeclared(t *testing.T) {

	_, err := loadEnv(t, `{"af_1":{
	  "client":{"id":"af-client"},
	  "authorize":{"url":"https://up/auth"},
	  "token":{"url":"https://up/token"},
	  "profile":{"source":"token","path":"data"}
	}}`, "af_1")

	if err == nil {
		t.Fatal("a mapping without profile.fields.sub must be rejected at startup")
	}
}

func TestSubFieldMissingFailsClosed(t *testing.T) {

	e := newEnv(t, `{"af_1":{
	  "client":{"id":"af-client"},
	  "authorize":{"url":"#UP#/auth"},
	  "token":{"url":"#UP#/afdian/token"},
	  "profile":{"source":"token","path":"data","fields":{"sub":"no_such_field"}}
	}}`)
	e.route = "af_1"

	payload, status := e.exchange(t, tokenForm(e.code(t, "")))
	if status != http.StatusOK {
		t.Fatalf("status = %d", status)
	}

	req, _ := http.NewRequest(http.MethodGet, e.gateway.URL+"/userdata", nil)
	req.Header.Set("Authorization", "Bearer "+payload["access_token"].(string))

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("userdata: %v", err)
	}
	defer resp.Body.Close()

	// no fallback to another field and no pass-through: the request fails
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("missing declared sub must fail closed, got %d", resp.StatusCode)
	}
}

func TestBundledAdaptersShipWithTheBinary(t *testing.T) {
	t.Setenv("ADAPTER_ISSUER", "https://gw.example.com")
	t.Setenv("ADAPTER_REDIRECT_PREFIXES", "https://client.example.com/callback/")
	t.Setenv("ADAPTER_MAPPINGS", "")
	t.Setenv("AFDIAN_CLIENT_ID", "")
	t.Setenv("AFDIAN_CLIENT_SECRET", "")

	cfg, err := LoadConfigFromEnv()
	if err != nil {
		t.Fatalf("config: %v", err)
	}

	afdian, ok := cfg.Mappings["afdian"]
	if !ok {
		t.Fatalf("the afdian adapter must be compiled into the binary, got %v", cfg.Mappings)
	}
	// 适配器不带凭据：随二进制发布即就绪，运行时只受回调白名单约束
	if ready, reason := afdian.Ready(); !ready {
		t.Fatalf("bundled adapter must be ready: %s", reason)
	}
	if afdian.Profile.Fields.Subject != "user_id" {
		t.Fatalf("bundled sub mapping = %q", afdian.Profile.Fields.Subject)
	}
	if !afdian.HasProfile("oauth2") || !afdian.HasProfile("oidc") {
		t.Fatalf("bundled afdian profiles = %v", afdian.Profiles)
	}
}

func TestBundledAdapterCanBeOverridden(t *testing.T) {
	t.Setenv("ADAPTER_ISSUER", "https://gw.example.com")
	t.Setenv("ADAPTER_REDIRECT_PREFIXES", "https://client.example.com/callback/")
	t.Setenv("ADAPTER_MAPPINGS", `{"afdian":{"client":{"id":"override"},"authorize":{"url":"https://x/auth"},"token":{"url":"https://x/token"},"profile":{"source":"token","path":"data","fields":{"sub":"data.user_id"}}}}`)

	cfg, err := LoadConfigFromEnv()
	if err != nil {
		t.Fatalf("config: %v", err)
	}

	if got := cfg.Mappings["afdian"].Authorize.URL; got != "https://x/auth" {
		t.Fatalf("override did not win: %q", got)
	}
}

func TestStoreIsBoundedByBytes(t *testing.T) {
	store := NewStore(8 << 10) // 8 KiB budget

	value := strings.Repeat("a", 2000)
	accepted := 0

	for index := 0; index < 50; index += 1 {
		if err := store.Put(fmt.Sprintf("k%d", index), value, time.Minute); err == nil {
			accepted++
		}
	}

	if accepted == 0 || accepted >= 50 {
		t.Fatalf("accepted %d of 50 puts under an 8 KiB budget", accepted)
	}
	if store.used > store.budget {
		t.Fatalf("used %d bytes over budget %d", store.used, store.budget)
	}

	// A full store must refuse rather than evict live entries.
	if err := store.Put("one-more", value, time.Minute); err != errStoreFull {
		t.Fatalf("err = %v, want errStoreFull", err)
	}
}

func TestRedirectRejectsQueryAndPlainHTTP(t *testing.T) {
	e := newEnv(t, mappingTemplate)

	cases := []string{
		"https://client.example.com/callback/x?next=//evil",
		"http://client.example.com/callback/x",
		"ftp://client.example.com/callback/x",
	}

	for _, redirect := range cases {
		resp, err := noRedirect().Get(e.gateway.URL + "/tr_1/authorize?response_type=code&client_id=logto&redirect_uri=" + url.QueryEscape(redirect))
		if err != nil {
			t.Fatalf("authorize: %v", err)
		}
		resp.Body.Close()

		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("redirect %q accepted (status %d)", redirect, resp.StatusCode)
		}
	}
}

func TestOIDCTokenSourceNeedsPath(t *testing.T) {
	_, err := loadEnv(t, `{"o_1":{"authorize":{"url":"https://u/a"},"token":{"url":"https://u/t"},"profiles":["oidc"],"profile":{"source":"token","fields":{"sub":"id"}}}}`, "o_1")

	if err == nil {
		t.Fatal("mode=oidc with source=token and no path must be rejected")
	}
}

func TestRateLimitAppliesToAuthorize(t *testing.T) {
	t.Setenv("ADAPTER_RATE_LIMIT", "1")
	t.Setenv("ADAPTER_RATE_BURST", "2")

	e := newEnv(t, mappingTemplate)

	got429 := false
	for index := 0; index < 6; index += 1 {
		resp, err := noRedirect().Get(e.gateway.URL + "/tr_1/authorize?response_type=code&client_id=logto&redirect_uri=" + url.QueryEscape(clientRedirect))
		if err != nil {
			t.Fatalf("authorize: %v", err)
		}
		resp.Body.Close()

		if resp.StatusCode == http.StatusTooManyRequests {
			got429 = true
		}
	}

	if !got429 {
		t.Fatal("an unauthenticated authorize flood must eventually be throttled")
	}
}

func TestSecurityHeadersAndParamCaps(t *testing.T) {
	e := newEnv(t, mappingTemplate)

	resp, err := http.Get(e.gateway.URL + "/healthz")
	if err != nil {
		t.Fatalf("healthz: %v", err)
	}
	defer resp.Body.Close()

	if resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing nosniff header: %v", resp.Header)
	}

	long := strings.Repeat("a", 3000)
	big := e.gateway.URL + "/tr_1/authorize?response_type=code&client_id=logto&redirect_uri=" + url.QueryEscape(clientRedirect) + "&state=" + long

	resp2, err := noRedirect().Get(big)
	if err != nil {
		t.Fatalf("authorize: %v", err)
	}
	resp2.Body.Close()

	if resp2.StatusCode != http.StatusBadRequest {
		t.Fatalf("oversized parameter status = %d, want 400", resp2.StatusCode)
	}
}

func TestTrustProxyUsesForwardedFor(t *testing.T) {
	t.Setenv("ADAPTER_RATE_LIMIT", "1")
	t.Setenv("ADAPTER_RATE_BURST", "1")
	t.Setenv("ADAPTER_TRUST_PROXY", "1")

	e := newEnv(t, mappingTemplate)

	// Single-hop XFF means the proxy *replaced* the header, so each value is a
	// real client. (Spoofing the first hop of a chain is covered by
	// TestSpoofedForwardedForDoesNotBypass.)
	statuses := []int{}
	for _, forwarded := range []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"} {
		req, _ := http.NewRequest(http.MethodGet, e.gateway.URL+"/tr_1/authorize?response_type=code&client_id=logto&redirect_uri="+url.QueryEscape(clientRedirect), nil)
		req.Header.Set("X-Forwarded-For", forwarded)

		resp, err := noRedirect().Do(req)
		if err != nil {
			t.Fatalf("authorize: %v", err)
		}
		resp.Body.Close()
		statuses = append(statuses, resp.StatusCode)
	}

	for _, status := range statuses {
		if status != http.StatusFound {
			t.Fatalf("distinct forwarded IPs must not share a bucket: %v", statuses)
		}
	}
}

func TestLimiterBucketsAreRecycled(t *testing.T) {
	limiter := newRateLimiter(10, 10)
	clock := time.Unix(1_700_000_000, 0)
	limiter.now = func() time.Time { return clock }

	for index := 0; index < 100; index += 1 {
		limiter.allow(fmt.Sprintf("10.0.0.%d", index))
	}

	if len(limiter.buckets) != 100 {
		t.Fatalf("buckets = %d", len(limiter.buckets))
	}

	clock = clock.Add(5 * time.Minute)
	limiter.sweep()

	if len(limiter.buckets) != 0 {
		t.Fatalf("idle buckets must be reclaimed, left %d", len(limiter.buckets))
	}
}

func TestRedirectsAreNotCacheable(t *testing.T) {
	e := newEnv(t, mappingTemplate)

	resp, err := noRedirect().Get(e.gateway.URL + "/tr_1/authorize?response_type=code&client_id=logto&redirect_uri=" + url.QueryEscape(clientRedirect))
	if err != nil {
		t.Fatalf("authorize: %v", err)
	}
	defer resp.Body.Close()

	if got := resp.Header.Get("Cache-Control"); got != "no-store" {
		t.Fatalf("redirect Cache-Control = %q, want no-store", got)
	}
}

func TestIPv6BucketsUse64Prefix(t *testing.T) {
	t.Setenv("ADAPTER_RATE_LIMIT", "1")
	t.Setenv("ADAPTER_RATE_BURST", "1")
	t.Setenv("ADAPTER_TRUST_PROXY", "1")

	e := newEnv(t, mappingTemplate)

	call := func(forwarded string) int {
		req, _ := http.NewRequest(http.MethodGet, e.gateway.URL+"/tr_1/authorize?response_type=code&client_id=logto&redirect_uri="+url.QueryEscape(clientRedirect), nil)
		req.Header.Set("X-Forwarded-For", forwarded)

		resp, err := noRedirect().Do(req)
		if err != nil {
			t.Fatalf("authorize: %v", err)
		}
		resp.Body.Close()

		return resp.StatusCode
	}

	first := call("2001:db8:1:2::1")
	samePrefix := call("2001:db8:1:2::99")
	otherPrefix := call("2001:db8:1:3::1")

	if first != http.StatusFound {
		t.Fatalf("first request = %d", first)
	}
	if samePrefix != http.StatusTooManyRequests {
		t.Fatalf("same /64 must share the bucket, got %d", samePrefix)
	}
	if otherPrefix != http.StatusFound {
		t.Fatalf("a different /64 must get its own bucket, got %d", otherPrefix)
	}
}

func TestSpoofedForwardedForDoesNotBypass(t *testing.T) {
	t.Setenv("ADAPTER_RATE_LIMIT", "1")
	t.Setenv("ADAPTER_RATE_BURST", "1")
	t.Setenv("ADAPTER_TRUST_PROXY", "1")

	e := newEnv(t, mappingTemplate)

	call := func(forwarded string) int {
		req, _ := http.NewRequest(http.MethodGet, e.gateway.URL+"/tr_1/authorize?response_type=code&client_id=logto&redirect_uri="+url.QueryEscape(clientRedirect), nil)
		req.Header.Set("X-Forwarded-For", forwarded)

		resp, err := noRedirect().Do(req)
		if err != nil {
			t.Fatalf("authorize: %v", err)
		}
		resp.Body.Close()

		return resp.StatusCode
	}

	// The attacker controls every hop except the one our proxy appended.
	statuses := []int{
		call("1.1.1.1, 10.0.0.1"),
		call("2.2.2.2, 10.0.0.1"),
		call("3.3.3.3, 10.0.0.1"),
	}

	if statuses[0] != http.StatusFound {
		t.Fatalf("first request = %d", statuses[0])
	}
	for _, status := range statuses[1:] {
		if status != http.StatusTooManyRequests {
			t.Fatalf("spoofed first hops must not create new buckets: %v", statuses)
		}
	}
}

func TestMaintenanceTrimsUnderPressure(t *testing.T) {
	store := NewStore(8 << 10)
	limiter := newRateLimiter(0, 0)

	for index := 0; index < 40; index += 1 {
		_ = store.Put(fmt.Sprintf("k%d", index), &routeRecord{RouteID: "r", Size: 1024}, time.Minute)
	}

	usedBefore := store.Used()
	if usedBefore <= (8<<10)*3/4 {
		t.Fatalf("expected pressure above the soft limit, used=%d", usedBefore)
	}

	maintenance := newMaintenance(store, limiter, mustIndex(t), time.Second, 8<<10)
	maintenance.tick()

	if store.Used() > 8<<10 {
		t.Fatalf("maintenance did not bring memory under budget: %d", store.Used())
	}
	if store.Used() >= usedBefore {
		t.Fatalf("maintenance did not trim: before=%d after=%d", usedBefore, store.Used())
	}
}

func BenchmarkAuthorize(b *testing.B) {
	e := newEnv(b, mappingTemplate)

	b.ReportAllocs()
	b.ResetTimer()

	for index := 0; index < b.N; index += 1 {
		resp, err := noRedirect().Get(e.gateway.URL + "/tr_1/authorize?response_type=code&client_id=logto&redirect_uri=" + url.QueryEscape(clientRedirect))
		if err != nil {
			b.Fatalf("authorize: %v", err)
		}
		resp.Body.Close()
	}
}

func TestRefreshSurvivesRestart(t *testing.T) {
	e := newEnv(t, mappingTemplate)

	first, status := e.exchange(t, tokenForm(e.code(t, "")))
	if status != http.StatusOK {
		t.Fatalf("status = %d", status)
	}

	// Simulate a restart: the in-memory route index is gone.
	e.server.store = NewStore(0)

	second, status := e.exchange(t, url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {first["refresh_token"].(string)},
		"client_id": {"logto"}, "client_secret": {"logto-secret"},
	})
	if status != http.StatusOK {
		t.Fatalf("refresh after restart status = %d payload=%v", status, second)
	}
	if second["access_token"] != "UP-AT-2" {
		t.Fatalf("refresh response = %v", second)
	}
}

func TestRefreshIndexResolvesRouteAfterRestart(t *testing.T) {
	e := newEnv(t, `{"a_1":{"authorize":{"url":"#UP#/auth"},"token":{"url":"#UP#/token"},"profile":{"userInfo":{"url":"#UP#/userinfo"},"fields":{"sub":"id"}}},
	          "b_1":{"authorize":{"url":"#UP#/auth"},"token":{"url":"#UP#/token"},"profile":{"userInfo":{"url":"#UP#/userinfo"},"fields":{"sub":"id"}}}}`)

	e.route = "a_1"

	if _, status := e.exchange(t, tokenForm(e.code(t, ""))); status != http.StatusOK {
		t.Fatalf("status = %d", status)
	}

	e.server.store = NewStore(0)

	// With two adapters the route must come from the persisted hash index —
	// guessing would leak the refresh token to the wrong provider.
	payload, status := e.exchange(t, url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {"UP-RT-1"},
		"client_id": {"logto"}, "client_secret": {"logto-secret"},
	})
	if status != http.StatusOK {
		t.Fatalf("index did not resolve the route: %d %v", status, payload)
	}

	// An unknown refresh token is still refused.
	payload, status = e.exchange(t, url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {"NEVER-ISSUED"},
		"client_id": {"logto"}, "client_secret": {"logto-secret"},
	})
	if status != http.StatusBadRequest || payload["error"] != "invalid_grant" {
		t.Fatalf("unknown token: %d %v", status, payload)
	}
}

func mustIndex(t *testing.T) *routeIndex {
	t.Helper()

	index, err := openRouteIndex(filepath.Join(t.TempDir(), "routes.json"))
	if err != nil {
		t.Fatalf("route index: %v", err)
	}

	return index
}

func TestRouteIndexPersistsOnlyHashes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "routes.json")

	index, err := openRouteIndex(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}

	index.Put("UP-RT-SECRET", "af_1", "oauth2", time.Hour)

	if err := index.Flush(); err != nil {
		t.Fatalf("flush: %v", err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if strings.Contains(string(raw), "UP-RT-SECRET") {
		t.Fatal("the refresh token must never be written to disk")
	}

	// A new process (fresh open) resolves the route.
	reopened, err := openRouteIndex(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}

	if route, profile, ok := reopened.Get("UP-RT-SECRET"); !ok || route != "af_1" || profile != "oauth2" {
		t.Fatalf("route = %q profile = %q ok=%v", route, profile, ok)
	}
}

func TestDefaultIssuerScheme(t *testing.T) {
	cases := map[string]string{
		":8080":          "http://localhost:8080",
		"127.0.0.1:8080": "http://127.0.0.1:8080",
		"[::1]:8080":     "http://[::1]:8080",
		"0.0.0.0:8080":   "https://0.0.0.0:8080",
		"gw.example.com": "https://gw.example.com",
		"10.0.0.5:8443":  "https://10.0.0.5:8443",
	}

	for addr, want := range cases {
		if got := defaultIssuer(addr, ""); got != want {
			t.Errorf("defaultIssuer(%q) = %q, want %q", addr, got, want)
		}
	}
}

func TestExplicitSchemeDeclaration(t *testing.T) {
	cases := map[string][2]string{
		"0.0.0.0:8080":   {"http", "http://0.0.0.0:8080"},
		"gw.example.com": {"http", "http://gw.example.com"},
		"127.0.0.1:8080": {"https", "https://127.0.0.1:8080"},
	}

	for addr, pair := range cases {
		if got := defaultIssuer(addr, pair[0]); got != pair[1] {
			t.Errorf("defaultIssuer(%q,%q) = %q, want %q", addr, pair[0], got, pair[1])
		}
	}

	t.Setenv("ADAPTER_ADDR", ":8080")
	t.Setenv("ADAPTER_REDIRECT_PREFIXES", "https://client.example.com/callback/")
	t.Setenv("ADAPTER_SCHEME", "ftp")
	t.Setenv("ADAPTER_ISSUER", "")
	t.Setenv("ADAPTER_MAPPINGS", "")

	if _, err := LoadConfigFromEnv(); err == nil {
		t.Fatal("an invalid ADAPTER_SCHEME must be rejected")
	}

	t.Setenv("ADAPTER_SCHEME", "https")

	cfg, err := LoadConfigFromEnv()
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	if cfg.Issuer != "https://localhost:8080" {
		t.Fatalf("issuer = %q", cfg.Issuer)
	}
}

func TestBaseURLJudgementOrder(t *testing.T) {
	t.Setenv("ADAPTER_ISSUER", "")
	t.Setenv("ADAPTER_ADDR", ":8080")
	t.Setenv("ADAPTER_REDIRECT_PREFIXES", "https://client.example.com/callback/")
	t.Setenv("ADAPTER_MAPPINGS", "")
	t.Setenv("ADAPTER_ROUTE_INDEX", filepath.Join(t.TempDir(), "routes.json"))

	cfg, err := LoadConfigFromEnv()
	if err != nil {
		t.Fatalf("config: %v", err)
	}

	server, err := NewServer(cfg, nil)
	if err != nil {
		t.Fatalf("server: %v", err)
	}

	query := "/afdian/authorize?response_type=code&client_id=afid&redirect_uri=" + url.QueryEscape("https://client.example.com/callback/x")

	// 1. TLS seen by the gateway (browser connected directly).
	tlsServer := httptest.NewTLSServer(server.Handler())
	defer tlsServer.Close()

	tlsClient := tlsServer.Client()
	tlsClient.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}

	resp, err := tlsClient.Get(tlsServer.URL + query)
	if err != nil {
		t.Fatalf("tls authorize: %v", err)
	}
	resp.Body.Close()

	location, _ := url.Parse(resp.Header.Get("Location"))
	want := tlsServer.URL + "/afdian/callback"
	if got := location.Query().Get("redirect_uri"); got != want {
		t.Fatalf("TLS: redirect_uri = %q, want %q", got, want)
	}

	// 2. Plain http, TLS terminated upstream: fall back to the proxy header.
	plain := httptest.NewServer(server.Handler())
	defer plain.Close()

	req, _ := http.NewRequest(http.MethodGet, plain.URL+query, nil)
	req.Header.Set("X-Forwarded-Proto", "https")

	resp2, err := noRedirect().Do(req)
	if err != nil {
		t.Fatalf("proxied authorize: %v", err)
	}
	resp2.Body.Close()

	location2, _ := url.Parse(resp2.Header.Get("Location"))
	want2 := "https://" + strings.TrimPrefix(plain.URL, "http://") + "/afdian/callback"
	if got := location2.Query().Get("redirect_uri"); got != want2 {
		t.Fatalf("proxy: redirect_uri = %q, want %q", got, want2)
	}

	// 3. Pinned issuer wins over both.
	pinned := *cfg
	pinned.Issuer = "https://pinned.example"
	pinned.IssuerPinned = true

	pinnedServer, err := NewServer(&pinned, nil)
	if err != nil {
		t.Fatalf("pinned server: %v", err)
	}

	plain2 := httptest.NewServer(pinnedServer.Handler())
	defer plain2.Close()

	req3, _ := http.NewRequest(http.MethodGet, plain2.URL+query, nil)
	req3.Header.Set("X-Forwarded-Proto", "http")

	resp3, err := noRedirect().Do(req3)
	if err != nil {
		t.Fatalf("pinned authorize: %v", err)
	}
	resp3.Body.Close()

	location3, _ := url.Parse(resp3.Header.Get("Location"))
	if got := location3.Query().Get("redirect_uri"); got != "https://pinned.example/afdian/callback" {
		t.Fatalf("pinned: redirect_uri = %q", got)
	}
}

func TestUnknownProviderIs404(t *testing.T) {
	e := newEnv(t, mappingTemplate)

	resp, err := noRedirect().Get(e.gateway.URL + "/nope/authorize?response_type=code&client_id=logto")
	if err != nil {
		t.Fatalf("authorize: %v", err)
	}
	resp.Body.Close()

	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown provider status = %d", resp.StatusCode)
	}
}

func TestDiscoveryHasNoJWKS(t *testing.T) {
	e := newEnv(t, mappingTemplate)

	resp, err := http.Get(e.gateway.URL + "/tr_1/.well-known/openid-configuration")
	if err != nil {
		t.Fatalf("discovery: %v", err)
	}
	defer resp.Body.Close()

	var document map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&document)

	if document["issuer"] != "https://gw.example.com/tr_1/oauth2" {
		t.Fatalf("issuer = %v", document["issuer"])
	}
	if _, ok := document["jwks_uri"]; ok {
		t.Fatal("a pure translation layer must not advertise jwks_uri: it signs nothing")
	}
	if fmt.Sprintf("%v", document["code_challenge_methods_supported"]) != "[S256]" {
		t.Fatalf("methods = %v", document["code_challenge_methods_supported"])
	}
}
