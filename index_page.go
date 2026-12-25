package main

import (
	"html/template"
	"net/http"
	"sort"
)

type indexProfile struct {
	Name         string
	Title        string
	Connector    string
	IDToken      string
	Authorize    string
	Callback     string
	Discovery    string
	JWKS         string
	HasDiscovery bool
}

type indexProvider struct {
	ID                string
	DefaultProfile    string
	Scope             string
	ClientAuth        string
	UpstreamPKCE      bool
	ProfileSource     string
	SubField          string
	UpstreamAuthorize string
	UpstreamToken     string
	UpstreamUserInfo  string
	UpstreamIssuer    string
	Profiles          []indexProfile
}

type indexPage struct {
	Issuer             string
	AdapterCount       int
	HasOIDC            bool
	Signing            string
	GatewayToken       string
	GatewayUserInfo    string
	GatewayUserInfoAlt string
	GatewayJWKS        string
	Providers          []indexProvider
}

var indexTemplate = template.Must(template.New("index").Parse(`<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>TO2 · 适配器总览</title>
<style>
  :root { color-scheme: dark; }
  * { box-sizing: border-box; }
  body { margin: 0; padding: 32px 20px 64px; font: 14px/1.55 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, "PingFang SC", "Microsoft YaHei", sans-serif; background: #0d1117; color: #e6edf3; }
  header, main, footer { max-width: 1180px; margin: 0 auto; }
  h1 { margin: 0 0 6px; font-size: 23px; }
  .sub { margin: 0 0 26px; color: #8b98a5; }
  .card { border: 1px solid #26303a; border-radius: 12px; padding: 18px 20px; margin: 0 0 18px; background: #161b22; }
  .card h2 { margin: 0 0 12px; font-size: 18px; display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
  .badge { font: 600 12px/1.6 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; color: #79c0ff; border: 1px solid #1f6feb66; background: #1f6feb1a; padding: 1px 8px; border-radius: 999px; }
  .badge.green { color: #7ee787; border-color: #2ea04366; background: #2ea0431a; }
  h3 { margin: 18px 0 8px; font-size: 12px; text-transform: uppercase; letter-spacing: .7px; color: #8b98a5; }
  .kv { display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 8px 26px; }
  .kv > div { min-width: 0; }
  .kv span { display: block; font-size: 11px; text-transform: uppercase; letter-spacing: .5px; color: #8b98a5; }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12.5px; color: #a5d6ff; word-break: break-all; }
  .table-wrap { overflow-x: auto; }
  table { width: 100%; border-collapse: collapse; min-width: 980px; }
  th, td { text-align: left; vertical-align: top; padding: 8px 10px; border-top: 1px solid #222b34; }
  tr:first-child th { border-top: 0; }
  th { color: #9aa7b4; font-weight: 500; font-size: 12px; white-space: nowrap; }
  td { font-size: 13px; }
  .muted { color: #8b98a5; font-size: 12px; }
  footer { margin-top: 28px; color: #8b98a5; font-size: 13px; }
  a { color: #79c0ff; text-decoration: none; }
  a:hover { text-decoration: underline; }
</style>
</head>
<body>
<header>
  <h1>TO2 · OAuth2 / OIDC 翻译网关</h1>
  <p class="sub">Issuer <code>{{.Issuer}}</code> · 适配器 <strong>{{.AdapterCount}}</strong> 个 · {{if .HasOIDC}}网关签名：{{.Signing}}{{else}}仅 OAuth2 输出（不签发 id_token）{{end}}</p>
</header>
<main>
<section class="card">
  <h2>共享端点</h2>
  <div class="kv">
    <div><span>Token（所有 profile）</span><code>{{.GatewayToken}}</code></div>
    <div><span>Userinfo（OAuth2）</span><code>{{.GatewayUserInfo}}</code> <span class="muted">别名 <code>{{.GatewayUserInfoAlt}}</code></span></div>
    <div><span>JWKS（oidc profile）</span><code>{{.GatewayJWKS}}</code></div>
  </div>
  <p class="muted">所有 profile 共用一个上游回调：<code>/{id}/callback</code>；profile 由 authorize 写入 connector session。</p>
</section>
{{range .Providers}}
<section class="card">
  <h2>{{.ID}} <span class="badge {{if .UpstreamIssuer}}green{{end}}">默认 profile: {{.DefaultProfile}}</span></h2>

  <h3>上游</h3>
  <div class="kv">
    <div><span>Authorization</span><code>{{.UpstreamAuthorize}}</code></div>
    <div><span>Token</span><code>{{.UpstreamToken}}</code></div>
    {{if .UpstreamUserInfo}}<div><span>Userinfo</span><code>{{.UpstreamUserInfo}}</code></div>{{else}}<div><span>Userinfo</span><span class="muted">无（profile 随换码返回）</span></div>{{end}}
    <div><span>Scope</span>{{if .Scope}}<code>{{.Scope}}</code>{{else}}<span class="muted">由调用方传入</span>{{end}}</div>
    <div><span>Client Auth（→上游）</span><code>{{.ClientAuth}}</code></div>
    <div><span>向上游 PKCE</span>{{if .UpstreamPKCE}}<code>S256</code>{{else}}<span class="muted">关闭</span>{{end}}</div>
    <div><span>Profile 来源 / sub</span><code>{{.ProfileSource}}</code> <span class="muted">/</span> <code>{{.SubField}}</code></div>
    {{if .UpstreamIssuer}}<div><span>上游 Issuer</span><code>{{.UpstreamIssuer}}</code></div>{{end}}
  </div>

  <h3>下游入口（按 URI profile 区分）</h3>
  <div class="table-wrap">
  <table>
    <tr><th>profile</th><th>下游连接器</th><th>id_token</th><th>Authorize</th><th>Callback</th><th>Discovery</th><th>JWKS</th></tr>
    {{range .Profiles}}
    <tr>
      <td><code>{{.Name}}</code><div class="muted">{{.Title}}</div></td>
      <td>{{.Connector}}</td>
      <td>{{.IDToken}}</td>
      <td><code>{{.Authorize}}</code></td>
      <td><code>{{.Callback}}</code></td>
      <td>{{if .HasDiscovery}}<code>{{.Discovery}}</code>{{else}}<span class="muted">—</span>{{end}}</td>
      <td>{{if .JWKS}}<code>{{.JWKS}}</code>{{else}}<span class="muted">—</span>{{end}}</td>
    </tr>
    {{end}}
  </table>
  </div>
</section>
{{end}}
</main>
<footer>健康检查 <a href="/healthz">/healthz</a></footer>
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

	page := indexPage{
		Issuer:             base,
		AdapterCount:       len(ids),
		HasOIDC:            s.cfg.HasOIDC(),
		GatewayToken:       base + "/token",
		GatewayUserInfo:    base + "/userdata",
		GatewayUserInfoAlt: base + "/userinfo",
		GatewayJWKS:        base + "/jwks.json",
	}
	if s.signer != nil {
		page.Signing = s.signer.Algorithm() + "（进程内临时密钥，重启后 kid 变化）"
	}

	for _, id := range ids {
		m := s.mappings[id]
		provider := indexProvider{
			ID:                id,
			DefaultProfile:    m.DefaultProfile(),
			Scope:             m.Authorize.Scope,
			ClientAuth:        m.Token.ClientAuth,
			UpstreamPKCE:      m.Authorize.PKCE,
			ProfileSource:     m.Profile.Source,
			SubField:          m.Profile.Fields.Subject,
			UpstreamAuthorize: m.Authorize.URL,
			UpstreamToken:     m.Token.URL,
			UpstreamUserInfo:  m.Profile.UserInfo.URL,
		}
		if m.UpstreamOIDC != nil {
			provider.UpstreamIssuer = m.UpstreamOIDC.Issuer
		}

		for _, name := range m.Profiles {
			entry := indexProfile{
				Name:         name,
				Authorize:    base + "/" + id + "/" + name + "/authorize",
				Callback:     base + "/" + id + "/callback",
				Discovery:    base + "/" + id + "/" + name + "/.well-known/openid-configuration",
				HasDiscovery: name != "oauth2",
			}
			switch name {
			case "oauth2":
				entry.Title = "下游 OAuth2"
				entry.Connector = "OAuth2"
				entry.IDToken = "移除"
			case "oidc":
				entry.Title = "下游 OIDC（网关签名）"
				entry.Connector = "OIDC"
				entry.IDToken = "网关签发 ES384 · 5min"
				entry.JWKS = base + "/jwks.json"
			case "oidc-jwt":
				entry.Title = "下游 OIDC（上游签名透穿）"
				entry.Connector = "OIDC"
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
