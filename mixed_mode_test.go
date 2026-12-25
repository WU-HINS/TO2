package main

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

const mixedMapping = `{
  "tr_1": {
    "authorize": {"url": "#UP#/auth", "scope": "profile"},
    "token": {"url": "#UP#/token"},
    "profile": {"userInfo": {"url": "#UP#/userinfo"}, "fields": {"sub": "id"}},
    "profiles": ["oauth2", "oidc", "oidc-jwt"],
    "upstreamOidc": {"issuer": "https://up.example.com", "jwksUri": "https://up.example.com/jwks", "algorithms": ["RS256"]}
  }
}`

func profileAuthorize(t *testing.T, e *env, profile string) (*url.URL, *http.Cookie) {
	t.Helper()

	target := e.gateway.URL + "/" + e.route + "/" + profile + "/authorize?response_type=code&client_id=logto" +
		"&redirect_uri=" + url.QueryEscape(clientRedirect) + "&state=st-1&nonce=n-1"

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

func profileCode(t *testing.T, e *env, profile string) string {
	t.Helper()

	location, session := profileAuthorize(t, e, profile)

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

func jwtClaims(t *testing.T, token string) map[string]any {
	t.Helper()

	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT: %q", token)
	}

	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode JWT payload: %v", err)
	}

	var claims map[string]any
	if err := json.Unmarshal(raw, &claims); err != nil {
		t.Fatalf("parse JWT payload: %v", err)
	}

	return claims
}

func TestMixedOAuth2ProfileStripsIDToken(t *testing.T) {
	e := newEnv(t, mixedMapping)

	payload, status := e.exchange(t, tokenForm(profileCode(t, e, "oauth2")))
	if status != http.StatusOK {
		t.Fatalf("token exchange = %d %v", status, payload)
	}
	if _, has := payload["id_token"]; has {
		t.Fatalf("oauth2 profile must strip id_token, got %v", payload)
	}
	if payload["access_token"] != "UP-AT-1" {
		t.Fatalf("access_token = %v", payload["access_token"])
	}
}

func TestMixedOIDCProfileSignsIDToken(t *testing.T) {
	e := newEnv(t, mixedMapping)

	payload, status := e.exchange(t, tokenForm(profileCode(t, e, "oidc")))
	if status != http.StatusOK {
		t.Fatalf("token exchange = %d %v", status, payload)
	}

	idToken, _ := payload["id_token"].(string)
	if idToken == "" || idToken == "UP.ID.TOKEN" {
		t.Fatalf("oidc profile must mint its own id_token, got %q", idToken)
	}

	claims := jwtClaims(t, idToken)
	if claims["sub"] != "u-1" {
		t.Fatalf("sub = %v", claims["sub"])
	}
	if claims["iss"] != "https://gw.example.com/tr_1/oidc" {
		t.Fatalf("iss = %v", claims["iss"])
	}
	if claims["aud"] != "logto" {
		t.Fatalf("aud = %v", claims["aud"])
	}
	if claims["nonce"] != "n-1" {
		t.Fatalf("nonce = %v", claims["nonce"])
	}
}

func TestMixedOIDCJWTProfilePassesUpstreamToken(t *testing.T) {
	e := newEnv(t, mixedMapping)

	payload, status := e.exchange(t, tokenForm(profileCode(t, e, "oidc-jwt")))
	if status != http.StatusOK {
		t.Fatalf("token exchange = %d %v", status, payload)
	}
	if payload["id_token"] != "UP.ID.TOKEN" {
		t.Fatalf("oidc-jwt profile must pass the upstream id_token through, got %v", payload["id_token"])
	}
}

func TestMixedProfileUnknownIs404(t *testing.T) {
	e := newEnv(t, mixedMapping)

	resp, err := http.Get(e.gateway.URL + "/tr_1/bogus/authorize?response_type=code&client_id=logto&redirect_uri=" + url.QueryEscape(clientRedirect))
	if err != nil {
		t.Fatalf("authorize: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown profile status = %d, want 404", resp.StatusCode)
	}
}

func TestMixedProfileDiscovery(t *testing.T) {
	e := newEnv(t, mixedMapping)

	get := func(profile string) map[string]any {
		t.Helper()
		resp, err := http.Get(e.gateway.URL + "/tr_1/" + profile + "/.well-known/openid-configuration")
		if err != nil {
			t.Fatalf("discovery: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("discovery %s status = %d", profile, resp.StatusCode)
		}
		var document map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&document)
		return document
	}

	oidcDoc := get("oidc")
	if oidcDoc["issuer"] != "https://gw.example.com/tr_1/oidc" {
		t.Fatalf("oidc issuer = %v", oidcDoc["issuer"])
	}
	if oidcDoc["jwks_uri"] != "https://gw.example.com/jwks.json" {
		t.Fatalf("oidc jwks_uri = %v", oidcDoc["jwks_uri"])
	}

	oauth2Doc := get("oauth2")
	if _, has := oauth2Doc["jwks_uri"]; has {
		t.Fatalf("oauth2 discovery must not advertise jwks_uri")
	}

	jwtDoc := get("oidc-jwt")
	if jwtDoc["jwks_uri"] != "https://up.example.com/jwks" {
		t.Fatalf("oidc-jwt jwks_uri = %v", jwtDoc["jwks_uri"])
	}
	if jwtDoc["issuer"] != "https://up.example.com" {
		t.Fatalf("oidc-jwt issuer = %v", jwtDoc["issuer"])
	}
	if !strings.HasSuffix(jwtDoc["authorization_endpoint"].(string), "/oidc-jwt/authorize") {
		t.Fatalf("oidc-jwt authorization_endpoint = %v", jwtDoc["authorization_endpoint"])
	}
}

func TestMixedOIDCJWTRequiresUpstreamIDToken(t *testing.T) {
	e := newEnv(t, `{"tr_1":{
		"authorize":{"url":"#UP#/auth"},
		"token":{"url":"#UP#/afdian/token"},
		"profile":{"source":"token","path":"data","fields":{"sub":"data.user_id"}},
		"profiles":["oidc-jwt"],
		"upstreamOidc":{"issuer":"https://up.example.com","jwksUri":"https://up.example.com/jwks"}
	}}`)

	payload, status := e.exchange(t, tokenForm(profileCode(t, e, "oidc-jwt")))
	if status != http.StatusBadGateway {
		t.Fatalf("oidc-jwt without upstream id_token = %d %v, want 502", status, payload)
	}
}

func TestIndexPageShowsMixedProfiles(t *testing.T) {
	e := newEnv(t, mixedMapping)

	resp, err := http.Get(e.gateway.URL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	defer resp.Body.Close()

	raw, _ := io.ReadAll(resp.Body)
	body := string(raw)

	for _, want := range []string{
		"/tr_1/oauth2/authorize",
		"/tr_1/oidc/authorize",
		"/tr_1/oidc-jwt/authorize",
		"oidc-jwt",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("index page is missing %q", want)
		}
	}
}

func TestMixedAuthorizeUsesSharedCallback(t *testing.T) {
	e := newEnv(t, mixedMapping)

	for _, profile := range []string{"oauth2", "oidc", "oidc-jwt"} {
		location, _ := profileAuthorize(t, e, profile)
		if got := location.Query().Get("redirect_uri"); got != "https://gw.example.com/tr_1/callback" {
			t.Fatalf("%s redirect_uri = %q, want the shared callback", profile, got)
		}
	}
}

func TestMixedDropsNullTokenFields(t *testing.T) {
	e := newEnv(t, `{"tr_1":{
		"authorize":{"url":"#UP#/auth"},
		"token":{"url":"#UP#/nulltoken"},
		"profile":{"source":"token","path":"data","fields":{"sub":"data.user_id"}},
		"profiles":["oidc-jwt"],
		"upstreamOidc":{"issuer":"https://up.example.com","jwksUri":"https://up.example.com/jwks"}
	}}`)

	payload, status := e.exchange(t, tokenForm(profileCode(t, e, "oidc-jwt")))
	if status != http.StatusOK {
		t.Fatalf("token exchange = %d %v", status, payload)
	}
	if payload["id_token"] != "UP.ID.TOKEN" || payload["access_token"] != "UP-AT-1" {
		t.Fatalf("token values were altered: %v", payload)
	}
	for _, key := range []string{"refresh_token", "expires_in", "token_type", "scope"} {
		if _, has := payload[key]; has {
			t.Fatalf("null field %q must be dropped, got %v", key, payload[key])
		}
	}
}

func TestAfdianOIDCProfileSignsFromTokenSource(t *testing.T) {
	e := newEnv(t, `{"tr_1":{
		"authorize":{"url":"#UP#/auth","scope":"basic"},
		"token":{"url":"#UP#/afdian/token"},
		"profile":{"source":"token","path":"data","fields":{"sub":"user_id"}},
		"profiles":["oauth2","oidc"]
	}}`)

	payload, status := e.exchange(t, tokenForm(profileCode(t, e, "oidc")))
	if status != http.StatusOK {
		t.Fatalf("token exchange = %d %v", status, payload)
	}

	idToken, _ := payload["id_token"].(string)
	if idToken == "" {
		t.Fatalf("oidc profile must mint an id_token, got %v", payload)
	}
	claims := jwtClaims(t, idToken)
	if claims["sub"] != "u-1" {
		t.Fatalf("sub = %v", claims["sub"])
	}
	if claims["iss"] != "https://gw.example.com/tr_1/oidc" {
		t.Fatalf("iss = %v", claims["iss"])
	}
	if payload["access_token"] == "" || payload["access_token"] == "UP-AT-1" {
		t.Fatalf("expected an opaque handle as access_token, got %v", payload["access_token"])
	}
}
