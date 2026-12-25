package main

import (
	"html/template"
	"net/http"
	"sort"
)

type indexProfile struct {
	Name          string
	Label         string
	ConnectorType string
	IDToken       string
	JWKS          string
	Authorize     string
	Callback      string
	Discovery     string
}

type indexProvider struct {
	ID                 string
	Mode               string
	ModeLabel          string
	IsOIDC             bool
	ConnectorType      string
	UpstreamAuthorize  string
	UpstreamToken      string
	UpstreamUserInfo   string
	Scope              string
	ClientAuth         string
	UpstreamPKCE       bool
	ProfileSource      string
	SubField           string
	GatewayAuthorize   string
	GatewayCallback    string
	GatewayDiscovery   string
	GatewayToken       string
	GatewayUserInfo    string
	GatewayUserInfoAlt string
	GatewayJWKS        string
	Profiles           []indexProfile
}

type indexPage struct {
	Issuer       string
	AdapterCount int
	HasOIDC      bool
	Signing      string
	Providers    []indexProvider
}

var indexTemplate = template.Must(template.New("index").Parse(`<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>TO2 · 适配器总览</title>
<style>
  :root { color-scheme: light dark; }
  * { box-sizing: border-box; }
  body { margin: 0; padding: 32px 20px 60px; font: 14px/1.55 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, "PingFang SC", "Microsoft YaHei", sans-serif; background: #0f1419; color: #e6edf3; }
  header, main, footer { max-width: 1080px; margin: 0 auto; }
  h1 { margin: 0 0 6px; font-size: 24px; letter-spacing: .2px; }
  .sub { margin: 0 0 28px; color: #8b98a5; }
  .sub code { color: #a5d6ff; }
  .card { border: 1px solid #26303a; border-radius: 12px; padding: 18px 20px; margin: 0 0 20px; background: #161c23; }
  .card h2 { margin: 0 0 14px; font-size: 18px; display: flex; align-items: center; gap: 10px; }
  .badge { font-size: 12px; font-weight: 600; padding: 2px 8px; border-radius: 999px; border: 1px solid; }
  .badge.oidc { color: #7ee787; border-color: #2ea04366; background: #2ea0431a; }
  .badge.translate { color: #79c0ff; border-color: #1f6feb66; background: #1f6feb1a; }
  h3 { margin: 18px 0 8px; font-size: 13px; text-transform: uppercase; letter-spacing: .6px; color: #8b98a5; }
  table { width: 100%; border-collapse: collapse; }
  th, td { text-align: left; vertical-align: top; padding: 7px 10px; border-top: 1px solid #222b34; }
  tr:first-child th, tr:first-child td { border-top: 0; }
  th { width: 190px; color: #9aa7b4; font-weight: 500; }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12.5px; color: #a5d6ff; word-break: break-all; }
  .muted { color: #8b98a5; }
  footer { margin-top: 30px; color: #8b98a5; font-size: 13px; }
  a { color: #79c0ff; text-decoration: none; }
  a:hover { text-decoration: underline; }
</style>
</head>
<body>
<header>
  <h1>TO2 · OAuth2 翻译网关</h1>
  <p class="sub">Issuer <code>{{.Issuer}}</code> · 适配器 <strong>{{.AdapterCount}}</strong> 个 · {{if .HasOIDC}}OIDC 签发：{{.Signing}}{{else}}仅 translate 模式（不签发 id_token）{{end}}</p>
</header>
<main>
{{range .Providers}}
<section class="card">
  <h2>{{.ID}} <span class="badge {{.Mode}}">{{.ModeLabel}}</span></h2>

  {{if .Profiles}}
  <h3>混合模式 · 按 URI 区分</h3>
  <table>
    <tr><th>profile</th><th>Authorize / Callback</th><th>下游连接器</th><th>id_token</th><th>JWKS</th></tr>
    {{range .Profiles}}
    <tr>
      <th><code>{{.Name}}</code><br><span class="muted">{{.Label}}</span></th>
      <td><code>{{.Authorize}}</code><br><code>{{.Callback}}</code></td>
      <td>{{.ConnectorType}}</td>
      <td>{{.IDToken}}</td>
      <td>{{if .JWKS}}<code>{{.JWKS}}</code>{{else}}<span class="muted">—</span>{{end}}</td>
    </tr>
    {{end}}
  </table>
  {{end}}

  <h3>连接参数（Logto 侧 · 默认入口）</h3>
  <table>
    <tr><th>连接器类型</th><td>{{.ConnectorType}}</td></tr>
    <tr><th>Authorization 端点</th><td><code>{{.GatewayAuthorize}}</code></td></tr>
    <tr><th>Token 端点</th><td><code>{{.GatewayToken}}</code></td></tr>
    {{if .IsOIDC}}<tr><th>JWKS URI</th><td><code>{{.GatewayJWKS}}</code></td></tr>
    <tr><th>Discovery</th><td><code>{{.GatewayDiscovery}}</code></td></tr>{{else}}<tr><th>Userinfo 端点</th><td><code>{{.GatewayUserInfo}}</code> <span class="muted">（别名 <code>{{.GatewayUserInfoAlt}}</code>）</span></td></tr>{{end}}
    <tr><th>Client ID / Secret</th><td>由调用方提供（你在上游应用注册的那一对；网关不保存）</td></tr>
    <tr><th>Scope</th><td>{{if .Scope}}<code>{{.Scope}}</code>{{else}}<span class="muted">调用方传入 / 上游默认</span>{{end}}</td></tr>
    <tr><th>sub 映射</th><td>取上游 <code>{{.SubField}}</code> 映射为 <code>sub</code></td></tr>
  </table>

  <h3>上游 URI 地址</h3>
  <table>
    <tr><th>Authorization</th><td><code>{{.UpstreamAuthorize}}</code></td></tr>
    <tr><th>Token</th><td><code>{{.UpstreamToken}}</code></td></tr>
    {{if .UpstreamUserInfo}}<tr><th>Userinfo</th><td><code>{{.UpstreamUserInfo}}</code></td></tr>{{else}}<tr><th>Userinfo</th><td><span class="muted">无（profile 随换码返回）</span></td></tr>{{end}}
    <tr><th>客户端认证（TO2→上游）</th><td><code>{{.ClientAuth}}</code></td></tr>
    <tr><th>向上游 PKCE</th><td>{{if .UpstreamPKCE}}开启（S256）{{else}}<span class="muted">关闭</span>{{end}}</td></tr>
    <tr><th>Profile 来源</th><td><code>{{.ProfileSource}}</code></td></tr>
  </table>

  <h3>TO2 对该适配器开放的 URI</h3>
  <table>
    <tr><th>Authorize</th><td><code>{{.GatewayAuthorize}}</code></td></tr>
    <tr><th>Callback</th><td><code>{{.GatewayCallback}}</code></td></tr>
    <tr><th>Discovery</th><td><code>{{.GatewayDiscovery}}</code></td></tr>
    <tr><th>Token（共享）</th><td><code>{{.GatewayToken}}</code></td></tr>
    <tr><th>Userinfo（共享）</th><td><code>{{.GatewayUserInfo}}</code></td></tr>
    {{if .IsOIDC}}<tr><th>JWKS（共享）</th><td><code>{{.GatewayJWKS}}</code></td></tr>{{end}}
  </table>
</section>
{{end}}
</main>
<footer>健康检查 <a href="/healthz">/healthz</a>{{if .HasOIDC}} · JWKS <a href="/jwks.json">/jwks.json</a>{{end}}</footer>
</body>
</html>
`))

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	base := s.baseURL(r)
	ids := make([]string, 0, len(s.mappings))
	for id := range s.mappings {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	page := indexPage{Issuer: base, AdapterCount: len(ids), HasOIDC: s.cfg.HasOIDC()}
	if s.signer != nil {
		page.Signing = s.signer.Algorithm() + "（进程内临时密钥，重启后 kid 变化）"
	}

	for _, id := range ids {
		m := s.mappings[id]
		defaultProfile := m.DefaultProfile()
		modeClass := "translate"
		if defaultProfile == "oidc" || defaultProfile == "oidc-jwt" {
			modeClass = "oidc"
		}

		provider := indexProvider{
			ID:                 id,
			Mode:               modeClass,
			IsOIDC:             modeClass == "oidc",
			UpstreamAuthorize:  m.Authorize.URL,
			UpstreamToken:      m.Token.URL,
			UpstreamUserInfo:   m.Profile.UserInfo.URL,
			Scope:              m.Authorize.Scope,
			ClientAuth:         m.Token.ClientAuth,
			UpstreamPKCE:       m.Authorize.PKCE,
			ProfileSource:      m.Profile.Source,
			SubField:           m.Profile.Fields.Subject,
			GatewayAuthorize:   base + "/" + id + "/authorize",
			GatewayCallback:    base + "/" + id + "/callback",
			GatewayDiscovery:   base + "/" + id + "/.well-known/openid-configuration",
			GatewayToken:       base + "/token",
			GatewayUserInfo:    base + "/userdata",
			GatewayUserInfoAlt: base + "/userinfo",
		}
		provider.ModeLabel = "默认 profile: " + defaultProfile
		switch defaultProfile {
		case "oidc":
			provider.ConnectorType = "OIDC（Logto OIDC connector）"
			provider.GatewayJWKS = base + "/jwks.json"
		case "oidc-jwt":
			provider.ConnectorType = "OIDC（Logto OIDC connector）"
			if m.UpstreamOIDC != nil {
				provider.GatewayJWKS = m.UpstreamOIDC.JWKSURI
			}
		default:
			provider.ConnectorType = "OAuth2（Logto OAuth2 connector）"
		}

		for _, name := range m.Profiles {
			entry := indexProfile{
				Name:      name,
				Authorize: base + "/" + id + "/" + name + "/authorize",
				Callback:  base + "/" + id + "/callback",
				Discovery: base + "/" + id + "/" + name + "/.well-known/openid-configuration",
			}
			switch name {
			case "oauth2":
				entry.Label = "下游 OAuth2，移除 id_token"
				entry.ConnectorType = "OAuth2"
				entry.IDToken = "移除（纯 OAuth2 响应）"
			case "oidc":
				entry.Label = "下游 OIDC，网关签发 id_token"
				entry.ConnectorType = "OIDC"
				entry.IDToken = "网关重签 / 代签（ES384，5min）"
				entry.JWKS = base + "/jwks.json"
			case "oidc-jwt":
				entry.Label = "下游 OIDC，上游签名透穿"
				entry.ConnectorType = "OIDC"
				entry.IDToken = "上游 id_token 原样"
				if m.UpstreamOIDC != nil {
					entry.JWKS = m.UpstreamOIDC.JWKSURI
				}
			}
			provider.Profiles = append(provider.Profiles, entry)
		}

		page.Providers = append(page.Providers, provider)
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	setSecurityHeaders(w)
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'")

	_ = indexTemplate.Execute(w, page)
}
