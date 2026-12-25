package main

import (
	"net/http"
	"net/url"
	"testing"
)

const upstreamPKCEMapping = `{
  "tr_1": {
    "authorize": {"url": "#UP#/auth", "scope": "openid profile email", "pkce": true},
    "token": {"url": "#UP#/token"},
    "profile": {"userInfo": {"url": "#UP#/userinfo"}, "fields": {"sub": "id"}},
    "profiles": ["oauth2"]
  }
}`

// Upstream-facing PKCE: the gateway must send a fresh code_challenge to the
// provider and present the matching code_verifier at the token exchange.
func TestUpstreamPKCE(t *testing.T) {
	e := newEnv(t, upstreamPKCEMapping)

	location, session := e.authorize(t, "")
	query := location.Query()
	challenge := query.Get("code_challenge")

	if challenge == "" {
		t.Fatal("upstream authorize request has no code_challenge")
	}
	if method := query.Get("code_challenge_method"); method != "S256" {
		t.Fatalf("code_challenge_method = %q, want S256", method)
	}

	req, _ := http.NewRequest(http.MethodGet,
		e.gateway.URL+"/tr_1/callback?code=good-code&state="+url.QueryEscape(query.Get("state")), nil)
	req.AddCookie(session)

	resp, err := noRedirect().Do(req)
	if err != nil {
		t.Fatalf("callback: %v", err)
	}
	defer resp.Body.Close()

	target, _ := url.Parse(resp.Header.Get("Location"))
	code := target.Query().Get("code")
	if code == "" {
		t.Fatalf("callback did not return a code: %v", resp.Header.Get("Location"))
	}

	payload, status := e.exchange(t, tokenForm(code))
	if status != http.StatusOK {
		t.Fatalf("token exchange = %d %v", status, payload)
	}

	e.mu.Lock()
	seen := e.seen[len(e.seen)-1]
	e.mu.Unlock()

	verifier := seen.Get("code_verifier")
	if verifier == "" {
		t.Fatal("upstream token request has no code_verifier")
	}
	if got := pkceS256(verifier); got != challenge {
		t.Fatalf("code_verifier does not match code_challenge: sha256 = %q, challenge = %q", got, challenge)
	}
}

// Existing adapters (pkce omitted) must not gain new authorization parameters.
func TestUpstreamPKCEOffByDefault(t *testing.T) {
	e := newEnv(t, mappingTemplate)

	location, _ := e.authorize(t, "")
	if got := location.Query().Get("code_challenge"); got != "" {
		t.Fatalf("code_challenge = %q, want empty when authorize.pkce is not set", got)
	}
	if got := location.Query().Get("code_challenge_method"); got != "" {
		t.Fatalf("code_challenge_method = %q, want empty when authorize.pkce is not set", got)
	}
}

// With pkce=true the mapping must fail closed if no challenge was supplied.
func TestUpstreamPKCEFailsClosedWithoutChallenge(t *testing.T) {
	cfg, err := loadEnv(t, `{"tr_1":{"authorize":{"url":"https://up.example/auth","pkce":true},"token":{"url":"https://up.example/token"},"profile":{"userInfo":{"url":"https://up.example/ui"},"fields":{"sub":"sub"}}}}`, "")
	if err != nil {
		t.Fatalf("config: %v", err)
	}

	if _, err := cfg.Mappings["tr_1"].AuthorizationURL("state-1", "", "https://client.example.com/callback/abc", "", "client-1", ""); err == nil {
		t.Fatal("AuthorizationURL with pkce=true and an empty challenge should error")
	}
}

func TestBundledDigitalPlatAdapter(t *testing.T) {
	t.Setenv("ADAPTER_ISSUER", "https://gw.example.com")
	t.Setenv("ADAPTER_REDIRECT_PREFIXES", "https://client.example.com/callback/")
	t.Setenv("ADAPTER_MAPPINGS", "")

	cfg, err := LoadConfigFromEnv()
	if err != nil {
		t.Fatalf("config: %v", err)
	}

	adapter, ok := cfg.Mappings["digitalplat"]
	if !ok {
		t.Fatal("the digitalplat adapter must be compiled into the binary")
	}
	if !adapter.Authorize.PKCE {
		t.Fatal("digitalplat adapter must enable upstream PKCE")
	}
	if adapter.UpstreamOIDC == nil || adapter.UpstreamOIDC.JWKSURI != "https://dashboard.digitalplat.org/oidc/jwks" {
		t.Fatalf("digitalplat adapter upstreamOidc = %+v", adapter.UpstreamOIDC)
	}
	for _, profile := range []string{"oauth2", "oidc", "oidc-jwt"} {
		if !adapter.HasProfile(profile) {
			t.Fatalf("digitalplat adapter is missing profile %q", profile)
		}
	}
	if adapter.Authorize.URL != "https://dashboard.digitalplat.org/oidc/authorize" {
		t.Fatalf("authorize url = %q", adapter.Authorize.URL)
	}
	if adapter.Token.URL != "https://dashboard.digitalplat.org/oidc/token" {
		t.Fatalf("token url = %q", adapter.Token.URL)
	}
	if adapter.Profile.UserInfo.URL != "https://dashboard.digitalplat.org/oidc/userinfo" {
		t.Fatalf("userinfo url = %q", adapter.Profile.UserInfo.URL)
	}
	if adapter.Profile.Fields.Subject != "sub" {
		t.Fatalf("sub mapping = %q", adapter.Profile.Fields.Subject)
	}
}

func TestBundledAdaptersCanBeDisabled(t *testing.T) {
	t.Setenv("ADAPTER_ISSUER", "https://gw.example.com")
	t.Setenv("ADAPTER_REDIRECT_PREFIXES", "https://client.example.com/callback/")
	t.Setenv("ADAPTER_BUNDLED", "0")
	t.Setenv("ADAPTER_MAPPINGS", `{"tr_1":{"authorize":{"url":"https://up.example/auth"},"token":{"url":"https://up.example/token"},"profile":{"userInfo":{"url":"https://up.example/ui"},"fields":{"sub":"sub"}}}}`)

	cfg, err := LoadConfigFromEnv()
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	if _, ok := cfg.Mappings["digitalplat"]; ok {
		t.Fatal("ADAPTER_BUNDLED=0 must not load the embedded digitalplat adapter")
	}
	if _, ok := cfg.Mappings["tr_1"]; !ok {
		t.Fatal("ADAPTER_MAPPINGS adapter must still load")
	}
}
