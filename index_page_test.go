package main

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestIndexPageListsAdapters(t *testing.T) {
	e := newEnv(t, upstreamPKCEMapping)

	resp, err := http.Get(e.gateway.URL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Fatalf("content-type = %q", ct)
	}

	raw, _ := io.ReadAll(resp.Body)
	body := string(raw)

	for _, want := range []string{
		"tr_1",
		"https://gw.example.com/tr_1/oauth2/authorize",
		"https://gw.example.com/tr_1/callback",
		"https://gw.example.com/token",
		"https://gw.example.com/userdata",
		"OAuth2",
		e.upstream.URL + "/auth",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("index page is missing %q", want)
		}
	}
}

func TestIndexPageShowsOIDCMode(t *testing.T) {
	e := newEnv(t, `{"tr_1":{"profiles":["oidc"],"authorize":{"url":"#UP#/auth"},"token":{"url":"#UP#/token"},"profile":{"userInfo":{"url":"#UP#/userinfo"},"fields":{"sub":"id"}}}}`)

	resp, err := http.Get(e.gateway.URL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	defer resp.Body.Close()

	raw, _ := io.ReadAll(resp.Body)
	body := string(raw)

	for _, want := range []string{"oidc", "https://gw.example.com/jwks.json", "OIDC"} {
		if !strings.Contains(body, want) {
			t.Fatalf("index page is missing %q", want)
		}
	}
}
