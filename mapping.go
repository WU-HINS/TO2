package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Mapping is the whole translation, expressed as data. The gateway forwards the
// provider's tokens untouched: no id_token is minted, no claim is rewritten.
type Mapping struct {
	ID        string        `json:"-"`
	Authorize AuthorizeSpec `json:"authorize"`
	Token     TokenSpec     `json:"token"`
	Response  ResponseSpec  `json:"response"`
	Profile   ProfileSpec   `json:"profile"`
	// Profiles is the only downstream-mode switch (the legacy `mode` field is
	// gone):
	//   oauth2    - downstream OAuth2, upstream id_token stripped
	//   oidc      - downstream OIDC, gateway-signed id_token
	//   oidc-jwt  - downstream OIDC, upstream id_token passed through untouched
	Profiles []string `json:"profiles"`
	// UpstreamOIDC describes the upstream OIDC provider for the oidc-jwt
	// profile so discovery can advertise the real JWKS location.
	UpstreamOIDC *UpstreamOIDCSpec `json:"upstreamOidc"`

	http *http.Client
}

type UpstreamOIDCSpec struct {
	Issuer     string   `json:"issuer"`
	JWKSURI    string   `json:"jwksUri"`
	Algorithms []string `json:"algorithms"`
}

type AuthorizeSpec struct {
	URL              string            `json:"url"`
	Scope            string            `json:"scope"`
	ResponseType     string            `json:"responseType"`
	ClientIDField    string            `json:"clientIdField"`
	RedirectURIField string            `json:"redirectUriField"`
	Extra            map[string]string `json:"extra"`
	// PKCE initiates RFC 7636 S256 PKCE toward the upstream authorization
	// server. Some providers (e.g. DigitalPlat One) reject an authorization
	// request that carries no code_challenge. Off by default so existing
	// adapters keep their exact wire behavior.
	PKCE bool `json:"pkce"`
}

type TokenSpec struct {
	URL               string `json:"url"`
	ClientAuth        string `json:"clientAuth"` // body | basic
	GrantTypeField    string `json:"grantTypeField"`
	CodeField         string `json:"codeField"`
	RedirectURIField  string `json:"redirectUriField"`
	RefreshTokenField string `json:"refreshTokenField"`
	ClientIDField     string `json:"clientIdField"`
	ClientSecretField string `json:"clientSecretField"`
}

type ResponseSpec struct {
	ErrorCodePath    string `json:"errorCodePath"`
	ErrorMessagePath string `json:"errorMessagePath"`
}

type ProfileSpec struct {
	// Source: userinfo = provider issues tokens (pure passthrough);
	// token = profile arrives with the code exchange and there is no token at all.
	Source          string        `json:"source"`
	Path            string        `json:"path"`
	CacheTTLSeconds int           `json:"cacheTtlSeconds"`
	Fields          ProfileFields `json:"fields"`
	UserInfo        UserInfoSpec  `json:"userInfo"`
}

// ProfileFields declares how B-side data is recomposed into the A-side shape at
// request time. Empty fields = pass the B document through unchanged.
type ProfileFields struct {
	// Sub is the only field the adapter must map; everything else is passed
	// through to the middleware untouched.
	Subject string `json:"sub"`
}

type UserInfoSpec struct {
	URL  string `json:"url"`
	Auth string `json:"auth"` // bearer | none
}

func (m *Mapping) Name() string { return m.ID }

// HasProfile reports whether the mixed-mode URI profile is enabled for this mapping.
func (m *Mapping) HasProfile(profile string) bool {
	for _, candidate := range m.Profiles {
		if candidate == profile {
			return true
		}
	}

	return false
}

// DefaultProfile is the profile served by the bare /{id}/... entry (and used
// when a refresh token has no remembered profile). It is the first declared one.
func (m *Mapping) DefaultProfile() string {
	if len(m.Profiles) == 0 {
		return ""
	}

	return m.Profiles[0]
}

// Ready is always true: adapters ship with the binary and hold no credentials.
func (m *Mapping) Ready() (bool, string) { return true, "" }

func (m *Mapping) Validate() error {
	if m.Authorize.URL == "" {
		return fmt.Errorf("authorize.url is required")
	}
	if m.Token.URL == "" {
		return fmt.Errorf("token.url is required")
	}
	if m.Profile.UserInfo.URL == "" && m.Profile.Source != "token" {
		return fmt.Errorf("profile.userInfo.url is required unless profile.source=token")
	}

	m.withDefaults()
	// Never follow an upstream redirect: a 307 would replay the form body
	// (including the client secret) against another host.
	m.http = &http.Client{
		Timeout: 8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	if m.Token.ClientAuth != "body" && m.Token.ClientAuth != "basic" {
		return fmt.Errorf("token.clientAuth must be body or basic")
	}
	if m.Profile.Source != "userinfo" && m.Profile.Source != "token" {
		return fmt.Errorf("profile.source must be userinfo or token")
	}
	if m.Profile.Fields.Subject == "" {
		return fmt.Errorf("profile.fields.sub must be declared explicitly")
	}
	if len(m.Profiles) == 0 {
		return fmt.Errorf("profiles is required (want at least one of oauth2, oidc, oidc-jwt)")
	}
	for _, profile := range m.Profiles {
		switch profile {
		case "oauth2", "oidc", "oidc-jwt":
		default:
			return fmt.Errorf("profiles: unsupported profile %q (want oauth2, oidc or oidc-jwt)", profile)
		}
	}
	if m.HasProfile("oidc") && m.Profile.Source == "token" && m.Profile.Path == "" {
		return fmt.Errorf("profiles=oidc with profile.source=token needs profile.path: otherwise the whole token document becomes id_token claims")
	}
	if m.HasProfile("oidc-jwt") {
		if m.UpstreamOIDC == nil || m.UpstreamOIDC.JWKSURI == "" {
			return fmt.Errorf("profiles=oidc-jwt requires upstreamOidc.jwksUri")
		}
		if m.UpstreamOIDC.Issuer == "" {
			return fmt.Errorf("profiles=oidc-jwt requires upstreamOidc.issuer")
		}
	}

	return nil
}

func (m *Mapping) withDefaults() {
	if len(m.Profiles) == 0 {
		// Keep single-mode adapters terse: absent profiles means pure OAuth2 out.
		m.Profiles = []string{"oauth2"}
	}
	if m.Authorize.ResponseType == "" {
		m.Authorize.ResponseType = "code"
	}
	if m.Authorize.ClientIDField == "" {
		m.Authorize.ClientIDField = "client_id"
	}
	if m.Authorize.RedirectURIField == "" {
		m.Authorize.RedirectURIField = "redirect_uri"
	}
	if m.Token.ClientAuth == "" {
		m.Token.ClientAuth = "body"
	}
	if m.Token.GrantTypeField == "" {
		m.Token.GrantTypeField = "grant_type"
	}
	if m.Token.CodeField == "" {
		m.Token.CodeField = "code"
	}
	if m.Token.RedirectURIField == "" {
		m.Token.RedirectURIField = "redirect_uri"
	}
	if m.Token.RefreshTokenField == "" {
		m.Token.RefreshTokenField = "refresh_token"
	}
	if m.Token.ClientIDField == "" {
		m.Token.ClientIDField = "client_id"
	}
	if m.Token.ClientSecretField == "" {
		m.Token.ClientSecretField = "client_secret"
	}
	if m.Response.ErrorCodePath == "" {
		m.Response.ErrorCodePath = "error"
	}
	if m.Response.ErrorMessagePath == "" {
		m.Response.ErrorMessagePath = "error_description"
	}
	if m.Profile.UserInfo.Auth == "" {
		m.Profile.UserInfo.Auth = "bearer"
	}
	if m.Profile.Source == "" {
		if m.Profile.UserInfo.URL != "" {
			m.Profile.Source = "userinfo"
		} else {
			m.Profile.Source = "token"
		}
	}
	if m.Profile.Source != "userinfo" && m.Profile.Source != "token" {
		return
	}
	if m.Profile.CacheTTLSeconds <= 0 {
		m.Profile.CacheTTLSeconds = 600
	}
}

func (m *Mapping) AuthorizationURL(state, _ string, redirectURI, scope, clientID, codeChallenge string) (string, error) {
	target, err := url.Parse(m.Authorize.URL)
	if err != nil {
		return "", fmt.Errorf("authorize.url: %w", err)
	}

	query := target.Query()
	query.Set("response_type", m.Authorize.ResponseType)
	query.Set(m.Authorize.ClientIDField, clientID)
	query.Set(m.Authorize.RedirectURIField, redirectURI)
	query.Set("state", state)

	effectiveScope := scope
	if effectiveScope == "" {
		effectiveScope = m.Authorize.Scope
	}
	if effectiveScope != "" {
		query.Set("scope", effectiveScope)
	}
	if m.Authorize.PKCE {
		if codeChallenge == "" {
			return "", fmt.Errorf("authorize.pkce is enabled but no code challenge was generated")
		}
		query.Set("code_challenge", codeChallenge)
		query.Set("code_challenge_method", "S256")
	}
	for key, value := range m.Authorize.Extra {
		query.Set(key, value)
	}

	target.RawQuery = query.Encode()

	return target.String(), nil
}

// Exchange forwards the code exchange. The upstream response is returned as-is.
func (m *Mapping) Exchange(ctx context.Context, form url.Values, clientID, clientSecret string) (map[string]any, int, error) {
	return m.post(ctx, form, clientID, clientSecret)
}

// Refresh forwards the refresh grant, again untouched.
func (m *Mapping) Refresh(ctx context.Context, refreshToken, clientID, clientSecret string) (map[string]any, int, error) {
	form := url.Values{}
	form.Set(m.Token.GrantTypeField, "refresh_token")
	form.Set(m.Token.RefreshTokenField, refreshToken)

	return m.post(ctx, form, clientID, clientSecret)
}

func (m *Mapping) post(ctx context.Context, form url.Values, clientID, clientSecret string) (map[string]any, int, error) {
	if m.Token.ClientAuth != "basic" {
		form.Set(m.Token.ClientIDField, clientID)
		form.Set(m.Token.ClientSecretField, clientSecret)
	}

	request, err := http.NewRequestWithContext(ctx, http.MethodPost, m.Token.URL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, 0, err
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Accept-Encoding", "")

	if m.Token.ClientAuth == "basic" {
		request.SetBasicAuth(clientID, clientSecret)
	}

	response, err := m.http.Do(request)
	if err != nil {
		return nil, 0, fmt.Errorf("token request: %w", err)
	}
	defer response.Body.Close()

	raw, err := readUpstreamBody(response.Body)
	if err != nil {
		return nil, response.StatusCode, err
	}

	var document map[string]any
	if err := json.Unmarshal(raw, &document); err != nil {
		return nil, response.StatusCode, fmt.Errorf("token decode: %w", err)
	}

	return document, response.StatusCode, nil
}

func (m *Mapping) UserInfo(ctx context.Context, accessToken string) (map[string]any, int, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, m.Profile.UserInfo.URL, nil)
	if err != nil {
		return nil, 0, err
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Accept-Encoding", "")
	if m.Profile.UserInfo.Auth == "bearer" {
		request.Header.Set("Authorization", "Bearer "+accessToken)
	}

	response, err := m.http.Do(request)
	if err != nil {
		return nil, 0, fmt.Errorf("userinfo request: %w", err)
	}
	defer response.Body.Close()

	raw, err := readUpstreamBody(response.Body)
	if err != nil {
		return nil, response.StatusCode, err
	}

	var document map[string]any
	if err := json.Unmarshal(raw, &document); err != nil {
		return nil, response.StatusCode, fmt.Errorf("userinfo decode: %w", err)
	}

	return document, response.StatusCode, nil
}

// maxUpstreamBody bounds what we buffer from an upstream (1 MiB, reported
// explicitly instead of failing later as a JSON syntax error).
const maxUpstreamBody = 1 << 20

func readUpstreamBody(body io.Reader) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(body, maxUpstreamBody+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxUpstreamBody {
		return nil, fmt.Errorf("upstream response exceeded 1 MiB")
	}

	return raw, nil
}

// CleanData is the adapter's data plane: it maps `sub` and passes every other
// field through untouched. Nothing else is renamed, dropped or reshaped.
// sensitiveClaimKeys never reach an id_token, a /userdata response or a log line,
// even when a provider nests them inside the profile object.
// Only unambiguous credentials are dropped: "code" and "token" can be legitimate
// business fields and must pass through untouched.
var sensitiveClaimKeys = map[string]bool{
	"access_token": true, "accesstoken": true,
	"refresh_token": true, "refreshtoken": true,
	"id_token": true, "idtoken": true,
	"client_secret": true, "clientsecret": true,
	"authorization": true,
}

// Sanitize strips credential-shaped keys recursively.
func Sanitize(document map[string]any) map[string]any {
	out := make(map[string]any, len(document))

	for key, value := range document {
		if sensitiveClaimKeys[strings.ToLower(key)] {
			continue
		}

		out[key] = sanitizeValue(value)
	}

	return out
}

func sanitizeValue(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		return Sanitize(typed)
	case []any:
		clean := make([]any, 0, len(typed))
		for _, item := range typed {
			clean = append(clean, sanitizeValue(item))
		}

		return clean
	default:
		return typed
	}
}

// CleanData is the adapter's data plane. It cleans the provider document and
// stamps the explicitly declared subject. There is no fallback: a missing
// declaration or a missing field is an error, never a silent pass-through.
func (m *Mapping) CleanData(document map[string]any) (map[string]any, error) {
	if m.Profile.Fields.Subject == "" {
		return nil, fmt.Errorf("profile.fields.sub is not declared")
	}

	subject := stringAtPath(document, m.Profile.Fields.Subject)
	if subject == "" {
		return nil, fmt.Errorf("declared sub field %q is missing from the data", m.Profile.Fields.Subject)
	}

	out := Sanitize(document)
	out["sub"] = subject

	return out, nil
}

// ProfileFromToken returns the object the adapter will cache and replay at
// /userinfo when the provider issues no token of its own (profile.source=token).
func (m *Mapping) ProfileFromToken(document map[string]any) map[string]any {
	if m.Profile.Path == "" {
		return document
	}

	var current any = document
	for _, segment := range strings.Split(m.Profile.Path, ".") {
		object, ok := current.(map[string]any)
		if !ok {
			return document
		}
		current, ok = object[segment]
		if !ok {
			return document
		}
	}

	if object, ok := current.(map[string]any); ok {
		return object
	}

	return document
}

// upstreamErrorText extracts the provider's error fields for the log (never for
// the response body).
func (m *Mapping) upstreamErrorText(document map[string]any) string {
	code := stringAtPath(document, m.Response.ErrorCodePath)
	message := stringAtPath(document, m.Response.ErrorMessagePath)

	return strings.TrimSpace(code + " " + message)
}

func stringAtPath(document map[string]any, p string) string {
	var current any = document

	for _, segment := range strings.Split(p, ".") {
		object, ok := current.(map[string]any)
		if !ok {
			return ""
		}
		current, ok = object[segment]
		if !ok {
			return ""
		}
	}

	if text, ok := current.(string); ok {
		return text
	}

	return ""
}
