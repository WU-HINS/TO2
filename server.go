package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync/atomic"
	"time"
)

const sessionCookie = "adapter_session"

type authorizeSession struct {
	RouteID        string
	ClientID       string
	ClientRedirect string
	ClientState    string
	Nonce          string
	CodeChallenge  string
	// UpstreamCodeVerifier is the PKCE verifier this gateway appended to the
	// upstream authorization request (empty unless the adapter sets pkce=true).
	UpstreamCodeVerifier string
	UpstreamState        string
	// Profile is the mixed-mode URI profile ("" = adapter default).
	Profile string
}

type codeRecord struct {
	RouteID       string
	UpstreamCode  string
	ClientID      string
	RedirectURI   string
	CodeChallenge string
	// UpstreamCodeVerifier travels from the authorize session to the token
	// exchange so the gateway can present it to the upstream (RFC 7636).
	UpstreamCodeVerifier string
	Nonce                string
	Profile              string
}

type routeRecord struct {
	RouteID  string
	Profile  string         // mixed-mode profile remembered for refresh; "" = adapter default
	Document map[string]any // set for adapter-issued opaque handles (no upstream token)
	Size     int            // approximate bytes, computed once when cached
}

type Server struct {
	cfg      *Config
	limiter  *rateLimiter
	index    *routeIndex
	signer   *signer
	store    *Store
	mappings map[string]*Mapping
	now      func() time.Time
}

func NewServer(cfg *Config, signer *signer) (*Server, error) {
	mappings := make(map[string]*Mapping, len(cfg.Mappings))
	for id, mapping := range cfg.Mappings {
		mappings[id] = mapping
	}

	index, err := openRouteIndex(cfg.RouteIndex)
	if err != nil {
		return nil, fmt.Errorf("route index: %w", err)
	}

	return &Server{
		cfg:      cfg,
		index:    index,
		signer:   signer,
		store:    NewStore(cfg.MemoryBudget),
		mappings: mappings,
		limiter:  newRateLimiter(cfg.RateLimit, cfg.RateBurst),
		now:      time.Now,
	}, nil
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /{$}", s.handleIndex)
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /jwks.json", s.handleJWKS)
	mux.HandleFunc("POST /token", s.handleToken)
	mux.HandleFunc("GET /userinfo", s.handleUserInfo)
	mux.HandleFunc("GET /userdata", s.handleUserInfo)
	mux.HandleFunc("GET /{id}/authorize", s.handleAuthorize)
	mux.HandleFunc("GET /{id}/callback", s.handleCallback)
	mux.HandleFunc("GET /{id}/.well-known/openid-configuration", s.handleDiscovery)
	mux.HandleFunc("GET /{id}/{profile}/authorize", s.handleAuthorize)
	mux.HandleFunc("GET /{id}/{profile}/.well-known/openid-configuration", s.handleDiscovery)

	return withRecovery(limitedByIP(mux, s.limiter, s.cfg.TrustProxy))
}

func (s *Server) Close() {}
func (s *Server) Sweep() int {
	s.limiter.sweep()

	return s.store.Sweep()
}

// baseURL resolves the public origin for this request. Order of judgement:
//  1. an explicitly pinned ADAPTER_ISSUER wins outright;
//  2. otherwise the browser's own connection (TLS) decides;
//  3. when TLS is terminated upstream, fall back to what the reverse proxy says;
//  4. last resort, the configured/derived scheme.
func (s *Server) baseURL(r *http.Request) string {
	if s.cfg.IssuerPinned || r == nil {
		return s.cfg.Issuer
	}

	scheme := ""

	if r.TLS != nil {
		scheme = "https"
	}

	if scheme == "" {
		if forwarded := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto"))); forwarded == "https" || forwarded == "http" {
			scheme = forwarded
		}
	}

	if scheme == "" {
		scheme = strings.SplitN(s.cfg.Issuer, "://", 2)[0]
	}

	return scheme + "://" + r.Host
}

// callbackURL is shared by every mixed-mode profile: the profile is carried by
// the connector session, so the upstream only ever needs one callback URI.
func (s *Server) callbackURL(r *http.Request, routeID string) string {
	return s.baseURL(r) + "/" + routeID + "/callback"
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	statuses := make([]map[string]any, 0, len(s.mappings))

	for id, mapping := range s.mappings {
		ready, _ := mapping.Ready()
		statuses = append(statuses, map[string]any{"id": id, "started": ready})
	}

	sort.Slice(statuses, func(i, j int) bool {
		return statuses[i]["id"].(string) < statuses[j]["id"].(string)
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"inFlight": s.store.Len(),
		"providers": map[string]any{
			"registered": len(statuses),
			"started":    countStarted(statuses),
			"items":      statuses,
		},
	})
}

func (s *Server) handleJWKS(w http.ResponseWriter, _ *http.Request) {
	if s.signer == nil || !s.cfg.HasOIDC() {
		writeOAuthError(w, http.StatusNotFound, "not_found", "no OIDC mapping is configured")

		return
	}

	writeJSON(w, http.StatusOK, s.signer.jwks())
}

func countStarted(statuses []map[string]any) int {
	started := 0

	for _, status := range statuses {
		if status["started"].(bool) {
			started++
		}
	}

	return started
}

func (s *Server) handleDiscovery(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("id")
	profile := r.PathValue("profile")

	mapping, ok := s.mappings[name]
	if !ok {
		writeOAuthError(w, http.StatusNotFound, "invalid_request", "unknown provider")

		return
	}
	if profile == "" {
		profile = mapping.DefaultProfile()
	}
	if !mapping.HasProfile(profile) {
		writeOAuthError(w, http.StatusNotFound, "invalid_request", "unknown profile")

		return
	}

	base := s.baseURL(r) + "/" + name + "/" + profile
	document := map[string]any{
		"issuer":                                base,
		"authorization_endpoint":                base + "/authorize",
		"token_endpoint":                        s.cfg.Issuer + "/token",
		"userinfo_endpoint":                     s.cfg.Issuer + "/userinfo",
		"response_types_supported":              []string{"code"},
		"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
		"token_endpoint_auth_methods_supported": []string{"client_secret_post", "client_secret_basic"},
		"code_challenge_methods_supported":      []string{"S256"},
	}

	switch profile {
	case "oidc":
		if s.signer != nil {
			document["jwks_uri"] = s.baseURL(r) + "/jwks.json"
			document["id_token_signing_alg_values_supported"] = []string{s.signer.Algorithm()}
			document["subject_types_supported"] = []string{"public"}
		}
	case "oidc-jwt":
		// The id_token keeps the upstream signature: advertise the upstream
		// issuer/JWKS verbatim.
		if mapping.UpstreamOIDC != nil {
			document["issuer"] = mapping.UpstreamOIDC.Issuer
			document["jwks_uri"] = mapping.UpstreamOIDC.JWKSURI
			if len(mapping.UpstreamOIDC.Algorithms) > 0 {
				document["id_token_signing_alg_values_supported"] = mapping.UpstreamOIDC.Algorithms
			}
			document["subject_types_supported"] = []string{"public"}
		}
	}

	writeJSON(w, http.StatusOK, document)
}

// capacityLogged throttles "store full" logs to once per 5s.
var capacityLogged atomic.Int64

func logCapacityOnce(reason string) {
	now := time.Now().Unix()

	for {
		last := capacityLogged.Load()
		if now-last < 5 {
			return
		}
		if capacityLogged.CompareAndSwap(last, now) {
			log.Printf("capacity: %s", reason)

			return
		}
	}
}

func (s *Server) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("id")

	mapping, ok := s.mappings[name]
	if !ok {
		writeOAuthError(w, http.StatusNotFound, "invalid_request", "unknown provider")

		return
	}

	if ready, reason := mapping.Ready(); !ready {
		log.Printf("provider %q not started: %s", name, reason)
		writeOAuthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "provider is registered but not started")

		return
	}

	profile := r.PathValue("profile")
	if profile == "" {
		profile = mapping.DefaultProfile()
	}
	if !mapping.HasProfile(profile) {
		writeOAuthError(w, http.StatusNotFound, "invalid_request", "unknown profile")

		return
	}

	query := r.URL.Query()

	if tooLong(query.Get("client_id"), query.Get("redirect_uri"), query.Get("state"), query.Get("nonce"), query.Get("scope"), query.Get("code_challenge"), query.Get("code_challenge_method")) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "parameter too long")

		return
	}

	if query.Get("response_type") != "code" {
		writeOAuthError(w, http.StatusBadRequest, "unsupported_response_type", "only response_type=code is supported")

		return
	}

	clientID := query.Get("client_id")
	if clientID == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "client_id is required")

		return
	}

	redirectURI := query.Get("redirect_uri")
	if redirectURI == "" || !allowedRedirect(redirectURI, s.cfg.AllowedRedirects) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "redirect_uri is not registered for this client")

		return
	}

	challenge := query.Get("code_challenge")
	if challenge != "" && query.Get("code_challenge_method") != "S256" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "only code_challenge_method=S256 is supported")

		return
	}

	// Upstream-facing PKCE: some providers require the *client* (this gateway)
	// to send code_challenge. It is per-request and independent of any PKCE
	// the downstream client may have sent.
	var upstreamVerifier, upstreamChallenge string

	if mapping.Authorize.PKCE {
		verifier, err := generateCodeVerifier()
		if err != nil {
			writeOAuthError(w, http.StatusInternalServerError, "server_error", "cannot generate PKCE verifier")

			return
		}

		upstreamVerifier = verifier
		upstreamChallenge = pkceS256(verifier)
	}

	upstreamState, err := randomID(24)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "cannot generate state")

		return
	}

	sessionID, err := randomID(24)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "cannot generate session")

		return
	}

	if err := s.store.Put("sess:"+sessionID, &authorizeSession{
		RouteID:              name,
		ClientID:             clientID,
		ClientRedirect:       redirectURI,
		ClientState:          query.Get("state"),
		Nonce:                query.Get("nonce"),
		CodeChallenge:        challenge,
		UpstreamCodeVerifier: upstreamVerifier,
		UpstreamState:        upstreamState,
		Profile:              profile,
	}, 10*time.Minute); err != nil {
		logCapacityOnce("session store full")
		writeOAuthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "gateway is at capacity")

		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie + "_" + name,
		Value:    sessionID,
		Path:     "/",
		MaxAge:   600,
		HttpOnly: true,
		Secure:   strings.HasPrefix(s.cfg.Issuer, "https://"),
		SameSite: http.SameSiteLaxMode,
	})

	target, err := mapping.AuthorizationURL(upstreamState, query.Get("nonce"), s.callbackURL(r, name), query.Get("scope"), clientID, upstreamChallenge)
	if err != nil {
		writeOAuthError(w, http.StatusBadGateway, "server_error", err.Error())

		return
	}

	setSecurityHeaders(w)
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, target, http.StatusFound)
}

func (s *Server) handleCallback(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("id")

	if _, ok := s.mappings[name]; !ok {
		writeOAuthError(w, http.StatusNotFound, "invalid_request", "unknown provider")

		return
	}

	cookie, err := r.Cookie(sessionCookie + "_" + name)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "missing session cookie")

		return
	}

	raw, ok := s.store.Get("sess:" + cookie.Value)
	if !ok {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "unknown or expired session")

		return
	}

	session, ok := raw.(*authorizeSession)
	if !ok || session.RouteID != name {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "session does not match provider")

		return
	}
	query := r.URL.Query()

	if tooLong(query.Get("state"), query.Get("code"), query.Get("client_id"), query.Get("redirect_uri"), query.Get("scope")) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "parameter too long")

		return
	}

	// Check state before consuming: a forged callback must not burn the session (M3).
	if query.Get("state") != session.UpstreamState {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "state mismatch")

		return
	}

	if _, ok := s.store.Take("sess:" + cookie.Value); !ok {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "session already consumed")

		return
	}

	http.SetCookie(w, &http.Cookie{Name: sessionCookie + "_" + name, Value: "", Path: "/", MaxAge: -1})

	if upstreamError := query.Get("error"); upstreamError != "" {
		code := "server_error"
		if upstreamError == "access_denied" {
			code = "access_denied"
		}
		log.Printf("provider %q returned error=%q description=%q", name,
			truncateForLog(upstreamError, 64), truncateForLog(query.Get("error_description"), 200))
		s.redirectToClient(w, r, session, "", code, "")

		return
	}

	code := query.Get("code")
	if code == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "missing code")

		return
	}

	ourCode, err := randomID(32)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "cannot generate code")

		return
	}

	record := &codeRecord{
		RouteID:              name,
		UpstreamCode:         code,
		ClientID:             session.ClientID,
		RedirectURI:          session.ClientRedirect,
		CodeChallenge:        session.CodeChallenge,
		UpstreamCodeVerifier: session.UpstreamCodeVerifier,
		Nonce:                session.Nonce,
		Profile:              session.Profile,
	}

	if err := s.store.Put("code:"+ourCode, record, 2*time.Minute); err != nil {
		logCapacityOnce("code store full")
		writeOAuthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "gateway is at capacity")

		return
	}

	s.redirectToClient(w, r, session, ourCode, "", "")
}

func (s *Server) redirectToClient(w http.ResponseWriter, r *http.Request, session *authorizeSession, code, errorCode, errorDescription string) {
	target, err := url.Parse(session.ClientRedirect)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "invalid client redirect_uri")

		return
	}

	query := target.Query()
	if code != "" {
		query.Set("code", code)
	}
	if errorCode != "" {
		query.Set("error", errorCode)
		if errorDescription != "" {
			query.Set("error_description", errorDescription)
		}
	}
	if session.ClientState != "" {
		query.Set("state", session.ClientState)
	}
	target.RawQuery = query.Encode()

	setSecurityHeaders(w)
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, target.String(), http.StatusFound)
}

// POST /token — forwards the grant upstream and relays the response verbatim.
func (s *Server) handleToken(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)

	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "cannot parse form")

		return
	}

	clientID, clientSecret, ok := extractClientCredentials(r)
	if !ok {
		w.Header().Set("WWW-Authenticate", `Basic realm="token"`)
		writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "client authentication required")

		return
	}

	if tooLong(r.PostForm.Get("code"), r.PostForm.Get("refresh_token"), r.PostForm.Get("client_id"), r.PostForm.Get("redirect_uri"), r.PostForm.Get("code_verifier")) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "parameter too long")

		return
	}

	switch r.PostForm.Get("grant_type") {
	case "authorization_code":
		s.forwardCodeGrant(w, r, clientID, clientSecret)
	case "refresh_token":
		s.forwardRefreshGrant(w, r, clientID, clientSecret)
	case "":
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "grant_type is required")
	default:
		writeOAuthError(w, http.StatusBadRequest, "unsupported_grant_type", "only authorization_code and refresh_token are supported")
	}
}

func (s *Server) forwardCodeGrant(w http.ResponseWriter, r *http.Request, clientID, clientSecret string) {
	code := r.PostForm.Get("code")
	if code == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "code is required")

		return
	}

	raw, ok := s.store.Get("code:" + code)
	if !ok {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "unknown, expired or already used code")

		return
	}

	record, ok := raw.(*codeRecord)
	if !ok || record.ClientID != clientID {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "code was issued to another client")

		return
	}

	redirectURI := r.PostForm.Get("redirect_uri")
	if redirectURI == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "redirect_uri is required")

		return
	}
	if redirectURI != record.RedirectURI {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "redirect_uri mismatch")

		return
	}

	if record.CodeChallenge != "" {
		verifier := r.PostForm.Get("code_verifier")
		if verifier == "" {
			writeOAuthError(w, http.StatusBadRequest, "invalid_request", "code_verifier is required for this authorization code")

			return
		}
		if pkceS256(verifier) != record.CodeChallenge {
			writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "PKCE verification failed")

			return
		}
	}

	if _, ok := s.store.Take("code:" + code); !ok {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "code already consumed")

		return
	}

	mapping := s.mappings[record.RouteID]

	form := url.Values{}
	form.Set(mapping.Token.GrantTypeField, "authorization_code")
	form.Set(mapping.Token.CodeField, record.UpstreamCode)
	// The upstream code was issued for the gateway callback; forwarding the
	// client's redirect_uri here breaks strict providers (RFC 6749 §4.1.3).
	form.Set(mapping.Token.RedirectURIField, s.callbackURL(r, record.RouteID))
	if record.UpstreamCodeVerifier != "" {
		form.Set("code_verifier", record.UpstreamCodeVerifier)
	}

	s.relayTokenResponse(w, r, mapping, form, clientID, clientSecret, record.Nonce, record.Profile)
}

// routeForRefresh resolves which adapter issued a refresh token. The index is
// in memory, so after a restart we fall back to the only adapter when exactly
// one is started — otherwise a long-lived upstream refresh token would be
// unusable until the user logs in again.
func (s *Server) routeForRefresh(refresh string) (string, string, bool) {
	if raw, ok := s.store.Get("rt:" + refresh); ok {
		if record, ok := raw.(*routeRecord); ok {
			return record.RouteID, record.Profile, true
		}
	}

	// Fall back to the persisted hash index: after a restart the in-memory route
	// is gone, but the profile is persisted alongside the route hash.
	if route, profile, ok := s.index.Get(refresh); ok {
		return route, profile, true
	}

	return "", "", false
}

func (s *Server) forwardRefreshGrant(w http.ResponseWriter, r *http.Request, clientID, clientSecret string) {
	refresh := r.PostForm.Get("refresh_token")
	if refresh == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "refresh_token is required")

		return
	}

	routeID, profile, ok := s.routeForRefresh(refresh)
	if !ok {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "unknown refresh token")

		return
	}

	mapping, ok := s.mappings[routeID]
	if !ok {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "mapping no longer exists")

		return
	}

	samples, status, err := mapping.Refresh(r.Context(), refresh, clientID, clientSecret)
	if err != nil {
		log.Printf("upstream refresh for %q failed: %v", routeID, err)
		writeOAuthError(w, http.StatusBadGateway, "temporarily_unavailable", "upstream refresh failed")

		return
	}

	s.relay(w, r, mapping, routeID, profile, samples, status, clientID, "", false)
}

func (s *Server) relayTokenResponse(w http.ResponseWriter, r *http.Request, mapping *Mapping, form url.Values, clientID, clientSecret, nonce, profile string) {
	document, status, err := mapping.Exchange(r.Context(), form, clientID, clientSecret)
	if err != nil {
		log.Printf("upstream token for %q failed: %v", mapping.ID, err)
		writeOAuthError(w, http.StatusBadGateway, "temporarily_unavailable", "upstream token request failed")

		return
	}

	s.relay(w, r, mapping, mapping.ID, profile, document, status, clientID, nonce, true)
}

// relay is where the two modes diverge:
//
//	translate - OAuth2 -> OAuth2: the upstream document is written untouched.
//	oidc      - OAuth2 -> OIDC: the same tokens are kept, and a new id_token is
//	            wrapped around them (this is encapsulation, not translation).
func (s *Server) relay(w http.ResponseWriter, r *http.Request, mapping *Mapping, routeID, profile string, document map[string]any, status int, clientID, nonce string, allowAdaptation bool) {
	if status >= 400 {
		log.Printf("upstream error for %q: %s", routeID, truncateForLog(mapping.upstreamErrorText(document), 200))
		writeJSON(w, status, document)

		return
	}

	// Drop top-level null optional fields (e.g. `"refresh_token": null`).
	// They carry no value, and strict clients such as Logto's OIDC connector
	// validate optionals as absent-or-typed, not nullable.
	response := dropNullFields(document)

	if token, ok := document["access_token"].(string); ok && token != "" {
		expires := intAtPath(document, "expires_in")
		if expires <= 0 {
			expires = 600
		}

		if err := s.store.Put("at:"+token, &routeRecord{RouteID: routeID, Profile: profile}, time.Duration(expires)*time.Second); err != nil {
			logCapacityOnce("route store full")
			writeOAuthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "gateway is at capacity")

			return
		}

		if refresh, ok := document["refresh_token"].(string); ok && refresh != "" {
			// Separate namespace: a refresh token must never be usable as a bearer.
			if err := s.store.Put("rt:"+refresh, &routeRecord{RouteID: routeID, Profile: profile}, 30*24*time.Hour); err != nil {
				logCapacityOnce("route store full")
			}

			// Persisted as a hash so a restart does not orphan a long-lived token.
			s.index.Put(refresh, routeID, profile, 30*24*time.Hour)
		}
	} else {
		// The provider issued no token: the adapter defines the shape itself —
		// an opaque handle plus a memory-only cache of the profile. A refresh
		// response is never adapted: it either carries tokens or it is an error.
		if !allowAdaptation || mapping.Profile.Source != "token" {
			log.Printf("upstream for %q returned no access_token", routeID)
			writeOAuthError(w, http.StatusBadGateway, "temporarily_unavailable", "upstream returned no access_token")

			return
		}

		profile := mapping.ProfileFromToken(document)
		handle, err := randomID(32)
		if err != nil {
			writeOAuthError(w, http.StatusInternalServerError, "server_error", "cannot issue handle")

			return
		}

		// A2: one cached profile must not be able to hold megabytes of memory.
		encoded, err := json.Marshal(profile)
		if err != nil || len(encoded) > maxCachedProfile {
			log.Printf("provider %q profile rejected: %d bytes", routeID, len(encoded))
			writeOAuthError(w, http.StatusBadGateway, "temporarily_unavailable", "provider profile is too large")

			return
		}

		ttl := time.Duration(mapping.Profile.CacheTTLSeconds) * time.Second
		if err := s.store.Put("pt:"+handle, &routeRecord{RouteID: routeID, Document: profile, Size: len(encoded)}, ttl); err != nil {
			logCapacityOnce("profile store full")
			writeOAuthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "gateway is at capacity")

			return
		}

		response = map[string]any{
			"access_token": handle,
			"token_type":   "Bearer",
			"expires_in":   mapping.Profile.CacheTTLSeconds,
		}
	}

	switch effectiveProfile(mapping, profile) {
	case "oidc":
		wrapped, err := s.wrapIDToken(r, mapping, routeID, profile, clientID, document, nonce)
		if err != nil {
			log.Printf("oidc wrapping for %q failed: %v", routeID, err)
			writeOAuthError(w, http.StatusInternalServerError, "server_error", "cannot sign id_token")

			return
		}

		if wrapped != "" {
			clone := make(map[string]any, len(response)+1)
			for key, value := range response {
				clone[key] = value
			}
			clone["id_token"] = wrapped
			response = clone
		}
	case "oauth2":
		// Pure OAuth2 downstream: never expose an id_token, even if upstream is OIDC.
		if _, hasIDToken := response["id_token"]; hasIDToken {
			clone := make(map[string]any, len(response))
			for key, value := range response {
				if key != "id_token" {
					clone[key] = value
				}
			}
			response = clone
		}
	case "oidc-jwt":
		// Upstream signature passthrough: require an upstream id_token and leave it untouched.
		if idToken, ok := response["id_token"].(string); !ok || idToken == "" {
			log.Printf("oidc-jwt profile for %q: upstream returned no id_token", routeID)
			writeOAuthError(w, http.StatusBadGateway, "temporarily_unavailable", "upstream returned no id_token for oidc-jwt profile")

			return
		}
	}

	writeJSON(w, status, response)
}

// effectiveProfile resolves a mixed-mode URI profile against the adapter default.
// "" keeps the legacy behavior (adapter mode), which is left untouched.
func effectiveProfile(mapping *Mapping, profile string) string {
	if profile != "" {
		return profile
	}

	return mapping.DefaultProfile()
}

// dropNullFields returns a shallow copy without keys whose value is nil, so a
// provider's explicit JSON nulls do not trip strict optional-field validators.
func dropNullFields(document map[string]any) map[string]any {
	out := make(map[string]any, len(document))

	for key, value := range document {
		if value == nil {
			continue
		}

		out[key] = value
	}

	return out
}

// wrapIDToken builds the OIDC envelope: same tokens, new signed id_token.
func (s *Server) wrapIDToken(r *http.Request, mapping *Mapping, routeID, profile, clientID string, document map[string]any, nonce string) (string, error) {
	if s.signer == nil {
		return "", fmt.Errorf("no signing key configured")
	}

	documentProfile := mapping.ProfileFromToken(document)
	if mapping.Profile.Source != "token" {
		if accessToken, ok := document["access_token"].(string); ok && accessToken != "" {
			if fetched, status, err := mapping.UserInfo(r.Context(), accessToken); err == nil && status < 400 {
				documentProfile = fetched
			}
		}
	}

	claims, err := mapping.CleanData(documentProfile)
	if err != nil {
		return "", err
	}

	now := s.now()
	issuer := s.baseURL(r) + "/" + routeID
	if profile != "" {
		issuer += "/" + profile
	}
	claims["iss"] = issuer
	claims["aud"] = clientID
	claims["iat"] = now.Unix()
	claims["exp"] = now.Add(5 * time.Minute).Unix()
	if nonce != "" {
		claims["nonce"] = nonce
	}

	return s.signer.sign(claims)
}

func (s *Server) handleUserInfo(w http.ResponseWriter, r *http.Request) {
	header := r.Header.Get("Authorization")
	token := strings.TrimSpace(strings.TrimPrefix(header, "Bearer "))
	if token == "" || token == header {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		writeOAuthError(w, http.StatusUnauthorized, "invalid_token", "missing bearer token")

		return
	}

	if raw, ok := s.store.Get("pt:" + token); ok {
		if cached, ok := raw.(*routeRecord); ok && cached.Document != nil {
			mapping := s.mappings[cached.RouteID]
			if mapping == nil {
				writeOAuthError(w, http.StatusInternalServerError, "server_error", "mapping no longer exists")

				return
			}

			document, err := mapping.CleanData(cached.Document)
			if err != nil {
				log.Printf("data plane for %q failed: %v", cached.RouteID, err)
				writeOAuthError(w, http.StatusBadGateway, "temporarily_unavailable", "provider data cannot be mapped")

				return
			}

			writeJSON(w, http.StatusOK, document)

			return
		}
	}

	raw, ok := s.store.Get("at:" + token)
	if !ok {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		writeOAuthError(w, http.StatusUnauthorized, "invalid_token", "unknown or expired token")

		return
	}

	record, ok := raw.(*routeRecord)
	if !ok {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "corrupted route index")

		return
	}

	mapping, ok := s.mappings[record.RouteID]
	if !ok {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "mapping no longer exists")

		return
	}

	document, status, err := mapping.UserInfo(r.Context(), token)
	if err != nil {
		log.Printf("userinfo for %q failed: %v", record.RouteID, err)
		writeOAuthError(w, http.StatusBadGateway, "temporarily_unavailable", "upstream userinfo failed")

		return
	}

	// Upstream errors are relayed as-is: a 401 must stay 401 so the client can
	// tell "token expired" from "provider broken" (R-2).
	if status >= 400 {
		if status == http.StatusUnauthorized {
			w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		}

		writeJSON(w, status, document)

		return
	}

	cleaned, err := mapping.CleanData(document)
	if err != nil {
		log.Printf("data plane for %q failed: %v", record.RouteID, err)
		writeOAuthError(w, http.StatusBadGateway, "temporarily_unavailable", "provider data cannot be mapped")

		return
	}

	writeJSON(w, http.StatusOK, cleaned)
}

func extractClientCredentials(r *http.Request) (string, string, bool) {
	if id, secret, ok := r.BasicAuth(); ok && id != "" && secret != "" {
		return id, secret, true
	}

	id := r.PostForm.Get("client_id")
	secret := r.PostForm.Get("client_secret")

	return id, secret, id != "" && secret != ""
}

func intAtPath(document map[string]any, path string) int {
	switch typed := document[path].(type) {
	case float64:
		return int(typed)
	case string:
		if parsed, err := time.ParseDuration(typed + "s"); err == nil {
			return int(parsed.Seconds())
		}
	}

	return 0
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	setSecurityHeaders(w)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeOAuthError(w http.ResponseWriter, status int, code, description string) {
	writeJSON(w, status, map[string]any{"error": code, "error_description": description})
}
