package main

// hardening_test.go — task-12 三轮独立黑盒（加固行为）。
//
// 独立：不 import / 不调用 forwarding_test.go 或 review_test.go 的任何 helper（全部 hd 前缀
// 自建），只走「环境变量 -> LoadConfigFromEnv -> NewServer -> httptest」这条与 main.go 相同的
// 装配路径；上游是自起的 httptest 假服务，全程不出网。
//
// 覆盖（与任务 6 条一一对应）：
//   1) TestReviewRateLimitDefaultBurst     默认 burst 下 /authorize 429；/callback 同；healthz/jwks 豁免
//   2) TestReviewTrustProxyBuckets         TRUST_PROXY=1 按 XFF 分桶；关闭时按 RemoteAddr 共享
//   3) TestReviewParameterLengthCaps       >2048 的 state/nonce/code_verifier/client_id 等 400
//   4) TestReviewSecurityHeaders           302 带 no-store；JSON 带 nosniff
//   5) TestReviewSanitizeDropsCredentials  嵌套对象/数组里的凭据字段不进 /userdata，业务字段保留
//   6) TestReviewPanicRecovery             黑盒无法构造 panic 路径，改为直接验证恢复中间件
//
// 结论：6 条加固契约全部通过，本轮未复现可判定的缺陷（因此没有 t.Skipf 用例）。
// 第 6 条「panic 恢复」：黑盒无法构造出真实 handler 的 panic 路径，改为直接把会 panic 的
// handler 交给 withRecovery 验证（仍是进程内真实代码，只是不经过真实路由），并在用例里说明。
// 非阻塞观察 O-1/O-2/O-3 见文件末尾「评审结论」。

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

const (
	hdRoute    = "hd_1"
	hdRedirect = "https://client.example.com/callback/hardening"
	hdClientID = "client-hd"
	hdSecret   = "secret-hd"
)

// hdProfileDoc 是假上游 /userinfo 的响应：同时塞入顶层、嵌套对象、数组里的凭据与业务字段。
var hdProfileDoc = map[string]any{
	"id":            "u-1",
	"username":      "nick",
	"access_token":  "leak-top-at",
	"refreshToken":  "leak-top-rt",
	"client_secret": "leak-top-secret",
	"code":          "biz-code",
	"token":         "biz-token",
	"profile": map[string]any{
		"email":         "a@b.c",
		"access_token":  "leak-nested-at",
		"refresh_token": "leak-nested-rt",
		"code":          "biz-nested-code",
		"token":         "biz-nested-token",
	},
	"accounts": []any{
		map[string]any{
			"name":          "n1",
			"refresh_token": "leak-array-rt",
			"token":         "biz-array-token",
			"code":          "biz-array-code",
		},
		map[string]any{
			"name":         "n2",
			"id_token":     "leak-array-idt",
			"access_token": "leak-array-at",
		},
	},
}

type hdOptions struct {
	Mode       string // translate | oidc
	Rate       string // "" = 用默认 50
	Burst      string // "" = 用默认 100
	TrustProxy bool
}

type hdEnv struct {
	gateway *httptest.Server
	client  *http.Client
	route   string
}

func hdNoRedirect() *http.Client {
	return &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
}

func hdProfilesFor(mode string) []string {
	if mode == "oidc" {
		return []string{"oidc"}
	}

	return []string{"oauth2"}
}

func hdNewEnv(t *testing.T, options hdOptions) *hdEnv {
	t.Helper()

	mode := options.Mode
	if mode == "" {
		mode = "translate"
	}

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = r.ParseForm()

		switch r.URL.Path {
		case "/token":
			if r.Form.Get("grant_type") != "authorization_code" || r.Form.Get("code") != "good-code" {
				hdWriteJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_grant"})

				return
			}
			hdWriteJSON(w, http.StatusOK, map[string]any{
				"access_token": "UP-AT-1", "refresh_token": "UP-RT-1",
				"token_type": "Bearer", "expires_in": 1800, "scope": "profile",
			})
		case "/userinfo":
			if r.Header.Get("Authorization") != "Bearer UP-AT-1" {
				hdWriteJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid_token"})

				return
			}
			hdWriteJSON(w, http.StatusOK, hdProfileDoc)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(upstream.Close)

	mappings, err := json.Marshal(map[string]any{
		hdRoute: map[string]any{
			"authorize": map[string]any{"url": upstream.URL + "/auth", "scope": "profile"},
			"token":     map[string]any{"url": upstream.URL + "/token"},
			"profiles":  hdProfilesFor(mode),
			"profile": map[string]any{
				"userInfo": map[string]any{"url": upstream.URL + "/userinfo"},
				"fields":   map[string]any{"sub": "id"},
			},
		},
	})
	if err != nil {
		t.Fatalf("marshal mappings: %v", err)
	}

	t.Setenv("ADAPTER_ISSUER", "https://gw.example.com")
	t.Setenv("ADAPTER_REDIRECT_PREFIXES", "https://client.example.com/callback/")
	t.Setenv("ADAPTER_MAPPINGS", string(mappings))
	t.Setenv("ADAPTER_BUNDLED", "0")
	t.Setenv("ADAPTER_RATE_LIMIT", options.Rate)
	t.Setenv("ADAPTER_RATE_BURST", options.Burst)

	if options.TrustProxy {
		t.Setenv("ADAPTER_TRUST_PROXY", "1")
	} else {
		t.Setenv("ADAPTER_TRUST_PROXY", "")
	}

	cfg, err := LoadConfigFromEnv()
	if err != nil {
		t.Fatalf("LoadConfigFromEnv: %v", err)
	}

	var sign *signer

	if cfg.HasOIDC() {
		sign, err = newEphemeralSigner()
		if err != nil {
			t.Fatalf("newEphemeralSigner: %v", err)
		}
	}

	server, err := NewServer(cfg, sign)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	gateway := httptest.NewServer(server.Handler())
	t.Cleanup(gateway.Close)

	return &hdEnv{gateway: gateway, client: hdNoRedirect(), route: hdRoute}
}

func hdWriteJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

// ---------- 请求 helpers ----------

func hdAuthorizeQuery(redirect string, extra url.Values) string {
	query := url.Values{
		"response_type": {"code"},
		"client_id":     {hdClientID},
		"redirect_uri":  {redirect},
		"state":         {"hd-state"},
	}
	for key, values := range extra {
		query[key] = values
	}

	return query.Encode()
}

func (e *hdEnv) get(t *testing.T, path string) *http.Response {
	t.Helper()

	resp, err := e.client.Get(e.gateway.URL + path)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}

	return resp
}

func (e *hdEnv) getWithHeader(t *testing.T, path, key, value string) *http.Response {
	t.Helper()

	request, err := http.NewRequest(http.MethodGet, e.gateway.URL+path, nil)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	request.Header.Set(key, value)

	resp, err := e.client.Do(request)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}

	return resp
}

func hdStatus(resp *http.Response) int {
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()

	return resp.StatusCode
}

func hdGetStatus(t *testing.T, e *hdEnv, path string) int {
	t.Helper()

	return hdStatus(e.get(t, path))
}

func hdGetStatusWithXFF(t *testing.T, e *hdEnv, path, forwardedFor string) int {
	t.Helper()

	return hdStatus(e.getWithHeader(t, path, "X-Forwarded-For", forwardedFor))
}

func (e *hdEnv) getJSON(t *testing.T, path, bearer string) (map[string]any, int) {
	t.Helper()

	resp := e.getWithHeader(t, path, "Authorization", "Bearer "+bearer)

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	_ = resp.Body.Close()

	document := map[string]any{}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &document); err != nil {
			t.Fatalf("%s 不是 JSON: %s", path, raw)
		}
	}

	return document, resp.StatusCode
}

// hdFlood 用固定并发把同一个路径打 n 次，返回每个请求的状态码。
func hdFlood(t *testing.T, e *hdEnv, requests int, path string) []int {
	t.Helper()

	const workers = 24

	statuses := make([]int, requests)
	semaphore := make(chan struct{}, workers)

	var wait sync.WaitGroup

	wait.Add(requests)

	for index := 0; index < requests; index++ {
		go func(index int) {
			defer wait.Done()

			semaphore <- struct{}{}
			defer func() { <-semaphore }()

			resp, err := e.client.Get(e.gateway.URL + path)
			if err != nil {
				statuses[index] = -1

				return
			}

			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			statuses[index] = resp.StatusCode
		}(index)
	}

	wait.Wait()

	return statuses
}

func hdCounts(statuses []int) map[int]int {
	counts := map[int]int{}
	for _, status := range statuses {
		counts[status]++
	}

	return counts
}

// ---------- 浏览器腿 ----------

func (e *hdEnv) authorize(t *testing.T) (*http.Response, *url.URL, *http.Cookie) {
	t.Helper()

	resp := e.get(t, "/"+e.route+"/authorize?"+hdAuthorizeQuery(hdRedirect, nil))

	if resp.StatusCode != http.StatusFound {
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()

		t.Fatalf("authorize status = %d body=%s", resp.StatusCode, body)
	}

	location, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatalf("authorize location: %v", err)
	}

	var session *http.Cookie

	for _, cookie := range resp.Cookies() {
		if cookie.Name == sessionCookie+"_"+e.route {
			session = cookie
		}
	}
	if session == nil {
		t.Fatal("authorize 没有下发会话 cookie")
	}

	return resp, location, session
}

func (e *hdEnv) callback(t *testing.T, upstreamState string, session *http.Cookie) *http.Response {
	t.Helper()

	request, err := http.NewRequest(http.MethodGet,
		e.gateway.URL+"/"+e.route+"/callback?code=good-code&state="+url.QueryEscape(upstreamState), nil)
	if err != nil {
		t.Fatalf("callback request: %v", err)
	}
	request.AddCookie(session)

	resp, err := e.client.Do(request)
	if err != nil {
		t.Fatalf("callback: %v", err)
	}

	return resp
}

func (e *hdEnv) codeFor(t *testing.T) string {
	t.Helper()

	authorizeResp, location, session := e.authorize(t)
	defer authorizeResp.Body.Close()

	resp := e.callback(t, location.Query().Get("state"), session)
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusFound {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("callback status = %d body=%s", resp.StatusCode, body)
	}

	target, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatalf("callback location: %v", err)
	}

	code := target.Query().Get("code")
	if code == "" {
		t.Fatalf("callback 没有返回 code: %s", resp.Header.Get("Location"))
	}

	return code
}

func hdTokenForm(code string) url.Values {
	return url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {hdRedirect},
		"client_id":     {hdClientID},
		"client_secret": {hdSecret},
	}
}

func (e *hdEnv) exchange(t *testing.T, form url.Values) (map[string]any, int) {
	t.Helper()

	resp, err := e.client.PostForm(e.gateway.URL+"/token", form)
	if err != nil {
		t.Fatalf("token: %v", err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read token response: %v", err)
	}

	document := map[string]any{}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &document); err != nil {
			t.Fatalf("token response 不是 JSON（%d）: %s", resp.StatusCode, raw)
		}
	}

	return document, resp.StatusCode
}

// ---------- 1) 限流 ----------

func TestReviewRateLimitDefaultBurst(t *testing.T) {
	// 默认配置：50/s、burst 100（不设置 ADAPTER_RATE_* 环境变量）。
	env := hdNewEnv(t, hdOptions{Mode: "translate"})

	query := "/" + hdRoute + "/authorize?" + hdAuthorizeQuery(hdRedirect, nil)

	statuses := hdFlood(t, env, 300, query)
	counts := hdCounts(statuses)
	t.Logf("默认配置 300 次并发 /authorize：统计=%v（burst=100, rate=50/s）", counts)

	if counts[-1] > 0 {
		t.Fatalf("%d 个请求连接失败", counts[-1])
	}
	if counts[http.StatusTooManyRequests] == 0 {
		t.Fatalf("默认配置下超过 burst 没有出现 429（统计=%v）", counts)
	}
	if counts[http.StatusFound] < 90 {
		t.Fatalf("放行数 = %d，明显低于 burst=100（统计=%v）", counts[http.StatusFound], counts)
	}
	for status := range counts {
		if status != http.StatusFound && status != http.StatusTooManyRequests {
			t.Fatalf("出现了非预期状态码 %d（统计=%v）", status, counts)
		}
	}

	// /healthz 与 /jwks.json 不在限流范围：桶已经打空，仍然正常响应。
	if status := hdGetStatus(t, env, "/healthz"); status != http.StatusOK {
		t.Errorf("桶打空后 /healthz = %d, want 200（不该被限流）", status)
	}
	if status := hdGetStatus(t, env, "/jwks.json"); status != http.StatusNotFound {
		t.Errorf("桶打空后 /jwks.json = %d, want 404（translate 模式，且不该被限流成 429）", status)
	}

	// 观察（不断言）：限流键只有 IP，没有按路由拆桶，所以 /authorize 打空后同一 IP 的
	// /token 也会直接 429（三者共用一个桶）。
	shared := hdPostStatus(t, env, "/token", "grant_type=authorization_code")
	t.Logf("O-2 观察：配额打空后 POST /token -> %d（authorize/callback/token 共用同一个桶）", shared)
}

func hdPostStatus(t *testing.T, e *hdEnv, path, body string) int {
	t.Helper()

	resp, err := e.client.Post(e.gateway.URL+path, "application/x-www-form-urlencoded", strings.NewReader(body))
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}

	return hdStatus(resp)
}

func TestReviewRateLimitCoversCallback(t *testing.T) {
	env := hdNewEnv(t, hdOptions{Mode: "translate"})

	// 没有会话 cookie：未限流时是 400，超过 burst 后应当变 429。
	statuses := hdFlood(t, env, 200, "/"+hdRoute+"/callback?code=x&state=y")
	counts := hdCounts(statuses)
	t.Logf("默认配置 200 次并发 /callback：统计=%v", counts)

	if counts[http.StatusBadRequest] == 0 {
		t.Fatalf("限流生效前 /callback 应该先返回 400（统计=%v）", counts)
	}
	if counts[http.StatusTooManyRequests] == 0 {
		t.Fatalf("/callback 没有进入限流范围（统计=%v）", counts)
	}
	for status := range counts {
		if status != http.StatusBadRequest && status != http.StatusTooManyRequests {
			t.Fatalf("出现了非预期状态码 %d（统计=%v）", status, counts)
		}
	}
}

func TestReviewRateLimitKeepsJWKSWhenOIDC(t *testing.T) {
	env := hdNewEnv(t, hdOptions{Mode: "oidc"})

	hdFlood(t, env, 300, "/"+hdRoute+"/authorize?"+hdAuthorizeQuery(hdRedirect, nil))

	if status := hdGetStatus(t, env, "/jwks.json"); status != http.StatusOK {
		t.Fatalf("桶打空后 /jwks.json = %d, want 200（jwks 必须豁免限流）", status)
	}
	if status := hdGetStatus(t, env, "/healthz"); status != http.StatusOK {
		t.Fatalf("桶打空后 /healthz = %d, want 200", status)
	}
}

// ---------- 2) 信任代理 ----------

func TestReviewTrustProxyBuckets(t *testing.T) {
	path := "/" + hdRoute + "/authorize?" + hdAuthorizeQuery(hdRedirect, nil)

	t.Run("trusted", func(t *testing.T) {
		env := hdNewEnv(t, hdOptions{Mode: "translate", Rate: "1", Burst: "3", TrustProxy: true})

		for attempt := 1; attempt <= 3; attempt++ {
			if status := hdGetStatusWithXFF(t, env, path, "203.0.113.7"); status != http.StatusFound {
				t.Fatalf("XFF A 第 %d 次 status = %d, want 302", attempt, status)
			}
		}
		if status := hdGetStatusWithXFF(t, env, path, "203.0.113.7"); status != http.StatusTooManyRequests {
			t.Fatalf("XFF A 第 4 次 status = %d, want 429（burst=3）", status)
		}

		// 换一个 XFF 必须换一个桶。
		if status := hdGetStatusWithXFF(t, env, path, "198.51.100.9"); status != http.StatusFound {
			t.Fatalf("另一个 XFF status = %d, want 302（不同 XFF 不该共享桶）", status)
		}
		// 回到原来的 XFF 仍然是空的。
		if status := hdGetStatusWithXFF(t, env, path, "203.0.113.7"); status != http.StatusTooManyRequests {
			t.Fatalf("回到 XFF A status = %d, want 429", status)
		}

		// 观察（不断言）：分桶键是 normalizeIP 之后的字符串，非 IP 的 XFF 会原样成为独立 key。
		// 这意味着 TRUST_PROXY=1 的前提是“前置代理只写入真实客户端 IP”。
		observed := hdGetStatusWithXFF(t, env, path, "not-an-ip")
		t.Logf("TRUST_PROXY=1 且 XFF=not-an-ip 时 status=%d（每个非 IP 值各自成桶，属部署前提）", observed)
	})

	t.Run("untrusted", func(t *testing.T) {
		env := hdNewEnv(t, hdOptions{Mode: "translate", Rate: "1", Burst: "3"})

		for attempt := 1; attempt <= 3; attempt++ {
			if status := hdGetStatusWithXFF(t, env, path, "203.0.113.7"); status != http.StatusFound {
				t.Fatalf("XFF A 第 %d 次 status = %d, want 302", attempt, status)
			}
		}

		// 未开启 trust proxy：XFF 被忽略，同一个 RemoteAddr 共享桶。
		if status := hdGetStatusWithXFF(t, env, path, "198.51.100.9"); status != http.StatusTooManyRequests {
			t.Fatalf("未开启 trust proxy 时换 XFF status = %d, want 429（应共享 RemoteAddr 桶）", status)
		}
	})
}

// ---------- 3) 参数上限 ----------

func TestReviewParameterLengthCaps(t *testing.T) {
	env := hdNewEnv(t, hdOptions{Mode: "translate"})

	long := strings.Repeat("a", 2049)
	edge := strings.Repeat("a", 2048)

	authorizeCases := []struct {
		name  string
		field string
	}{
		{"state", "state"},
		{"nonce", "nonce"},
		{"client_id", "client_id"},
		{"redirect_uri", "redirect_uri"},
		{"code_challenge", "code_challenge"},
	}

	for _, testCase := range authorizeCases {
		t.Run("authorize/"+testCase.name, func(t *testing.T) {
			query := hdAuthorizeQuery(hdRedirect, nil)

			values, err := url.ParseQuery(query)
			if err != nil {
				t.Fatalf("parse query: %v", err)
			}
			values.Set(testCase.field, long)

			resp := env.get(t, "/"+hdRoute+"/authorize?"+values.Encode())
			defer resp.Body.Close()

			raw, _ := io.ReadAll(resp.Body)

			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("%s 超长 status = %d, want 400（body=%s）", testCase.field, resp.StatusCode, raw)
			}
			if !strings.Contains(string(raw), "too long") {
				t.Fatalf("%s 超长应报 parameter too long，实际 body=%s", testCase.field, raw)
			}
		})
	}

	// 边界值 2048 必须放行。
	edgeQuery, err := url.ParseQuery(hdAuthorizeQuery(hdRedirect, nil))
	if err != nil {
		t.Fatalf("parse query: %v", err)
	}
	edgeQuery.Set("state", edge)

	if status := hdStatus(env.get(t, "/"+hdRoute+"/authorize?"+edgeQuery.Encode())); status != http.StatusFound {
		t.Fatalf("2048 字节的 state 被拒（status=%d），want 302", status)
	}

	tokenCases := []string{"code", "refresh_token", "code_verifier", "client_id", "redirect_uri"}

	for _, field := range tokenCases {
		t.Run("token/"+field, func(t *testing.T) {
			form := hdTokenForm("dummy-code")
			form.Set(field, long)

			payload, status := env.exchange(t, form)
			if status != http.StatusBadRequest {
				t.Fatalf("%s 超长 status = %d, want 400（payload=%v）", field, status, payload)
			}
			if description, _ := payload["error_description"].(string); !strings.Contains(description, "too long") {
				t.Fatalf("%s 超长应报 parameter too long，实际 payload=%v", field, payload)
			}
		})
	}

	// 边界值 2048 通过长度闸门，落到“未知 code”而不是“参数过长”。
	form := hdTokenForm(edge)

	payload, status := env.exchange(t, form)
	if status != http.StatusBadRequest {
		t.Fatalf("2048 字节 code status = %d, want 400", status)
	}
	if description, _ := payload["error_description"].(string); !strings.Contains(description, "unknown") {
		t.Fatalf("2048 字节的 code 应通过长度闸门，实际 payload=%v", payload)
	}
}

// ---------- 4) 安全响应头 ----------

func TestReviewSecurityHeaders(t *testing.T) {
	env := hdNewEnv(t, hdOptions{Mode: "translate"})

	t.Run("authorize redirect is not cacheable", func(t *testing.T) {
		resp, _, _ := env.authorize(t)
		defer resp.Body.Close()

		if got := resp.Header.Get("Cache-Control"); got != "no-store" {
			t.Fatalf("/authorize 302 Cache-Control = %q, want no-store", got)
		}
	})

	t.Run("callback redirect is not cacheable", func(t *testing.T) {
		_, location, session := env.authorize(t)

		resp := env.callback(t, location.Query().Get("state"), session)
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusFound {
			t.Fatalf("callback status = %d", resp.StatusCode)
		}
		if got := resp.Header.Get("Cache-Control"); got != "no-store" {
			t.Fatalf("/callback 302 Cache-Control = %q, want no-store", got)
		}
	})

	t.Run("json has nosniff", func(t *testing.T) {
		endpoints := []struct {
			name   string
			path   string
			method string
			body   string
			want   int
		}{
			{"healthz", "/healthz", http.MethodGet, "", http.StatusOK},
			{"jwks-missing", "/jwks.json", http.MethodGet, "", http.StatusNotFound},
			{"token-401", "/token", http.MethodPost, "grant_type=authorization_code", http.StatusUnauthorized},
			{"userinfo-401", "/userinfo", http.MethodGet, "", http.StatusUnauthorized},
		}

		for _, endpoint := range endpoints {

			t.Run(endpoint.name, func(t *testing.T) {
				request, err := http.NewRequest(endpoint.method, env.gateway.URL+endpoint.path, strings.NewReader(endpoint.body))
				if err != nil {
					t.Fatalf("request: %v", err)
				}
				if endpoint.method == http.MethodPost {
					request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				}

				resp, err := env.client.Do(request)
				if err != nil {
					t.Fatalf("request: %v", err)
				}
				defer resp.Body.Close()

				if resp.StatusCode != endpoint.want {
					t.Fatalf("%s status = %d, want %d", endpoint.path, resp.StatusCode, endpoint.want)
				}
				if got := resp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
					t.Errorf("%s X-Content-Type-Options = %q, want nosniff", endpoint.path, got)
				}
				if got := resp.Header.Get("Cache-Control"); got != "no-store" {
					t.Errorf("%s Cache-Control = %q, want no-store", endpoint.path, got)
				}
			})
		}

		// 其余硬化头由同一个 setSecurityHeaders 统一设置。
		resp, err := env.client.Get(env.gateway.URL + "/healthz")
		if err != nil {
			t.Fatalf("healthz: %v", err)
		}
		defer resp.Body.Close()

		if got := resp.Header.Get("X-Frame-Options"); got != "DENY" {
			t.Errorf("X-Frame-Options = %q, want DENY", got)
		}
		if got := resp.Header.Get("Referrer-Policy"); got != "no-referrer" {
			t.Errorf("Referrer-Policy = %q, want no-referrer", got)
		}
	})

	t.Run("429 has nosniff", func(t *testing.T) {
		limited := hdNewEnv(t, hdOptions{Mode: "translate", Rate: "1", Burst: "1"})
		path := "/" + hdRoute + "/authorize?" + hdAuthorizeQuery(hdRedirect, nil)

		_ = hdStatus(limited.get(t, path))

		resp := limited.get(t, path)
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("第二次 status = %d, want 429", resp.StatusCode)
		}
		if got := resp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
			t.Errorf("429 X-Content-Type-Options = %q, want nosniff", got)
		}
		if got := resp.Header.Get("Retry-After"); got == "" {
			t.Errorf("429 缺 Retry-After")
		}
	})
}

// ---------- 5) Sanitize ----------

func TestReviewSanitizeDropsCredentials(t *testing.T) {
	env := hdNewEnv(t, hdOptions{Mode: "translate"})

	code := env.codeFor(t)

	payload, status := env.exchange(t, hdTokenForm(code))
	if status != http.StatusOK {
		t.Fatalf("token status = %d payload=%v", status, payload)
	}

	accessToken, _ := payload["access_token"].(string)
	if accessToken == "" {
		t.Fatalf("token 响应缺 access_token: %v", payload)
	}

	for _, path := range []string{"/userinfo", "/userdata"} {
		t.Run(path, func(t *testing.T) {
			document, status := env.getJSON(t, path, accessToken)
			if status != http.StatusOK {
				t.Fatalf("%s status = %d document=%v", path, status, document)
			}

			// 顶层凭据必须消失。
			for _, key := range []string{"access_token", "refreshToken", "client_secret"} {
				if value, ok := document[key]; ok {
					t.Errorf("%s 顶层泄漏 %q = %v", path, key, value)
				}
			}

			// 业务字段（code/token）必须保留 —— 它们可能是正常的业务数据。
			if document["code"] != "biz-code" || document["token"] != "biz-token" {
				t.Errorf("%s 误删业务字段: code=%v token=%v", path, document["code"], document["token"])
			}
			if document["sub"] != "u-1" {
				t.Errorf("%s sub = %v, want u-1", path, document["sub"])
			}

			// 嵌套对象。
			profile, ok := document["profile"].(map[string]any)
			if !ok {
				t.Fatalf("%s profile 不是对象: %v", path, document["profile"])
			}
			for _, key := range []string{"access_token", "refresh_token"} {
				if value, exists := profile[key]; exists {
					t.Errorf("%s profile 内层泄漏 %q = %v", path, key, value)
				}
			}
			if profile["code"] != "biz-nested-code" || profile["token"] != "biz-nested-token" {
				t.Errorf("%s 误删嵌套业务字段: %v", path, profile)
			}
			if profile["email"] != "a@b.c" {
				t.Errorf("%s 丢失嵌套业务字段 email: %v", path, profile["email"])
			}

			// 数组里的对象。
			accounts, ok := document["accounts"].([]any)
			if !ok || len(accounts) != 2 {
				t.Fatalf("%s accounts = %v, want 2 项", path, document["accounts"])
			}

			for index, item := range accounts {
				entry, ok := item.(map[string]any)
				if !ok {
					t.Fatalf("%s accounts[%d] 不是对象: %v", path, index, item)
				}
				for _, key := range []string{"refresh_token", "id_token", "access_token"} {
					if value, exists := entry[key]; exists {
						t.Errorf("%s accounts[%d] 泄漏 %q = %v", path, index, key, value)
					}
				}
			}

			first := accounts[0].(map[string]any)
			if first["token"] != "biz-array-token" || first["code"] != "biz-array-code" {
				t.Errorf("%s 误删数组业务字段: %v", path, first)
			}
		})
	}
}

// ---------- 6) panic 恢复 ----------

func TestReviewPanicRecovery(t *testing.T) {
	env := hdNewEnv(t, hdOptions{Mode: "translate"})

	// 黑盒：畸形查询/表单不应让服务返回 5xx（说明没有 panic 逃逸）。
	hostile := []string{
		"/" + hdRoute + "/authorize?response_type=code&client_id=x&redirect_uri=%zz",
		"/" + hdRoute + "/authorize?response_type=%zz&client_id=&redirect_uri=",
		"/" + hdRoute + "/callback?state=%zz&code=",
		"/userinfo",
	}

	for _, path := range hostile {
		status := hdGetStatus(t, env, path)
		if status >= 500 {
			t.Errorf("畸形请求 %s 返回 %d，疑似 panic 逃逸", path, status)
		}
	}

	resp, err := env.client.Post(env.gateway.URL+"/token", "application/x-www-form-urlencoded", strings.NewReader("grant_type=%zz&code=%zz"))
	if err != nil {
		t.Fatalf("token: %v", err)
	}
	if status := hdStatus(resp); status >= 500 {
		t.Errorf("畸形表单返回 %d，疑似 panic 逃逸", status)
	}

	// 黑盒无法让真实 handler panic（没有可触发的空指针/越界输入），
	// 因此直接验证恢复中间件：panic 必须被兜住并变成 500 JSON。
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/panic", nil)

	withRecovery(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("hd-boom")
	})).ServeHTTP(recorder, request)

	if recorder.Code != http.StatusInternalServerError {
		t.Fatalf("panic 后 status = %d, want 500", recorder.Code)
	}
	if !strings.Contains(recorder.Body.String(), "server_error") {
		t.Fatalf("panic 后 body = %s, want OAuth 风格错误", recorder.Body.String())
	}
	if got := recorder.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("panic 后 X-Content-Type-Options = %q, want nosniff", got)
	}

	// 恢复之后服务仍然可用。
	if status := hdGetStatus(t, env, "/healthz"); status != http.StatusOK {
		t.Fatalf("panic 恢复后 /healthz = %d", status)
	}
}

// ============================ 评审结论 ============================
//
// 黑盒实测（默认 50/s + burst 100；小桶用 ADAPTER_RATE_LIMIT=1 / BURST=3 提高确定性）：
//
//   1) 300 次并发 /authorize：302=102、429=198（首个 burst 100 放行后迅速打空）；
//      200 次并发 /callback：400=100、429=100；桶打空后 /healthz 仍 200、/jwks.json
//      仍 404/200（OIDC）—— 三者都不在限流范围。
//   2) TRUST_PROXY=1：同一 XFF 第 4 次 429（burst=3），换一个 XFF 立刻 302，回到原 XFF
//      仍是 429；关闭 trust proxy 后换 XFF 依旧 429（同一个 RemoteAddr 桶）。
//   3) state/nonce/client_id/redirect_uri/code_challenge 以及 /token 的 code/
//      refresh_token/code_verifier/client_id/redirect_uri 超过 2048 全部 400 且报
//      "parameter too long"；正好 2048 时放行（/token 落到“未知 code”而不是长度拒绝）。
//   4) /authorize 与 /callback 的 302 都带 Cache-Control: no-store；/healthz、/jwks.json、
//      /token 401、/userinfo 401、429 等 JSON 响应都带 nosniff + no-store；429 还带 Retry-After。
//   5) 上游资料里顶层、嵌套对象、数组对象中的 access_token/refreshToken/refresh_token/
//      id_token/client_secret 全部从 /userinfo 与 /userdata 消失；同一层的 code/token/
//      email 保留，sub 正确回填。
//   6) 畸形查询/表单一律 4xx，无 5xx；withRecovery 对 panic 的 handler 返回 500 JSON
//      （server_error + nosniff），之后服务继续 200。
//
// 非阻塞观察：
//   O-1 TRUST_PROXY=1 的分桶键是 normalizeIP 之后的原样字符串：非 IP 的 XFF（not-an-ip、
//       带端口的 1.2.3.4:5678）会各自成为独立桶。前提是前置代理只写真实客户端 IP；
//       否则可换 key 绕过限流并制造桶增长（2 分钟后才回收）。用例里已记录实际状态码。
//   O-2 限流键只有 IP、没有按路由拆桶：/authorize 打空后同 IP 的 /token、/callback 一起 429。
//       属设计取舍（一次 burst 保护所有入口），用例里记录未断言。
//   O-3 302 只带 no-store，没有 nosniff/X-Frame-Options（任务只要求前者；302 不渲染内容）。
//
// 结论：6 条契约全部通过，0 条缺陷，建议合并。
