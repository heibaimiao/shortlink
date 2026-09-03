package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"shortlink/internal/redisclient"
	"shortlink/internal/security"
)

const (
	testAPIKey    = "test-key"
	testAPISecret = "test-secret"
	testAPIPrefix = "sal3l"
)

func TestCreateRequiresAllowedDomain(t *testing.T) {
	svc := newTestService()

	res := doSigned(t, svc, testAPIPath("/create"), map[string]string{
		"domain": "go.example.com",
		"code":   "abc",
		"url":    "https://example.com/page",
	})

	if res.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d; body: %s", res.Code, http.StatusForbidden, res.Body.String())
	}
}

func TestDirectAPIGetReturnsNotFound(t *testing.T) {
	svc := newTestService()

	req := httptest.NewRequest(http.MethodGet, "http://go.example.com"+testAPIPath("/domains/list"), nil)
	res := httptest.NewRecorder()
	svc.ServeHTTP(res, req)

	if res.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want %d; body: %s", res.Code, http.StatusNotFound, res.Body.String())
	}
}

func TestVersionRequiresAuth(t *testing.T) {
	svc := newTestService()

	req := httptest.NewRequest(http.MethodPost, "http://go.example.com"+testAPIPath("/version"), strings.NewReader("{}"))
	req.Header.Set("Content-Type", "application/json")
	res := httptest.NewRecorder()
	svc.ServeHTTP(res, req)

	if res.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want %d; body: %s", res.Code, http.StatusNotFound, res.Body.String())
	}
}

func TestVersionReturnsBuildInfo(t *testing.T) {
	svc := newTestService()

	res := doSigned(t, svc, testAPIPath("/version"), map[string]any{})
	if res.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body: %s", res.Code, http.StatusOK, res.Body.String())
	}
	var got map[string]string
	if err := json.Unmarshal(res.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v body=%s", err, res.Body.String())
	}
	if _, ok := got["commit"]; !ok {
		t.Fatalf("missing commit: %v", got)
	}
	if _, ok := got["built_at"]; !ok {
		t.Fatalf("missing built_at: %v", got)
	}
}

func TestUnsignedAPIPostReturnsNotFound(t *testing.T) {
	svc := newTestService()

	req := httptest.NewRequest(http.MethodPost, "http://go.example.com"+testAPIPath("/domains/list"), strings.NewReader("{}"))
	res := httptest.NewRecorder()
	svc.ServeHTTP(res, req)

	if res.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want %d; body: %s", res.Code, http.StatusNotFound, res.Body.String())
	}
	if strings.Contains(res.Body.String(), "invalid api key") {
		t.Fatalf("body leaks auth error: %s", res.Body.String())
	}
}

func TestAPICORSAllowsAnyHeader(t *testing.T) {
	svc := newTestService()

	req := httptest.NewRequest(http.MethodOptions, "http://go.example.com"+testAPIPath("/domains/list"), nil)
	req.Header.Set("Origin", "https://admin.example.com")
	res := httptest.NewRecorder()
	svc.ServeHTTP(res, req)

	if res.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d; body: %s", res.Code, http.StatusNoContent, res.Body.String())
	}
	if got := res.Header().Get("Access-Control-Allow-Headers"); got != "*" {
		t.Fatalf("Access-Control-Allow-Headers = %q, want *", got)
	}
}

func TestAllowedDomainCanCreateAndRedirect(t *testing.T) {
	svc := newTestService()

	add := doSigned(t, svc, testAPIPath("/domains/add"), map[string]string{
		"domain": "go.example.com",
	})
	if add.Code != http.StatusOK {
		t.Fatalf("add status = %d, want %d; body: %s", add.Code, http.StatusOK, add.Body.String())
	}

	create := doSigned(t, svc, testAPIPath("/create"), map[string]string{
		"domain": "go.example.com",
		"code":   "abc",
		"url":    "https://example.com/page",
	})
	if create.Code != http.StatusOK {
		t.Fatalf("create status = %d, want %d; body: %s", create.Code, http.StatusOK, create.Body.String())
	}

	req := httptest.NewRequest(http.MethodGet, "http://go.example.com/abc?uid=123&channel=douyin", nil)
	res := httptest.NewRecorder()
	svc.ServeHTTP(res, req)

	if res.Code != http.StatusFound {
		t.Fatalf("redirect status = %d, want %d; body: %s", res.Code, http.StatusFound, res.Body.String())
	}
	if got := res.Header().Get("Location"); got != "https://example.com/page?channel=douyin&uid=123" {
		t.Fatalf("Location = %q, want %q", got, "https://example.com/page?channel=douyin&uid=123")
	}
}

func TestRedirectIgnoresTrailingPathSegments(t *testing.T) {
	svc := newTestService()

	add := doSigned(t, svc, testAPIPath("/domains/add"), map[string]string{
		"domain": "go.example.com",
	})
	if add.Code != http.StatusOK {
		t.Fatalf("add status = %d, want %d; body: %s", add.Code, http.StatusOK, add.Body.String())
	}

	create := doSigned(t, svc, testAPIPath("/create"), map[string]string{
		"domain": "go.example.com",
		"code":   "HtA6OJ",
		"url":    "https://example.com/page",
	})
	if create.Code != http.StatusOK {
		t.Fatalf("create status = %d, want %d; body: %s", create.Code, http.StatusOK, create.Body.String())
	}

	req := httptest.NewRequest(http.MethodGet, "http://go.example.com/HtA6OJ/2022?appName=tuiqiu&channel=9998&apptype=0&aid=31018", nil)
	res := httptest.NewRecorder()
	svc.ServeHTTP(res, req)

	if res.Code != http.StatusFound {
		t.Fatalf("redirect status = %d, want %d; body: %s", res.Code, http.StatusFound, res.Body.String())
	}
	if got := res.Header().Get("Location"); got != "https://example.com/page?aid=31018&appName=tuiqiu&apptype=0&channel=9998" {
		t.Fatalf("Location = %q, want %q", got, "https://example.com/page?aid=31018&appName=tuiqiu&apptype=0&channel=9998")
	}
}

func TestImplicitRedirectReturnsHTML(t *testing.T) {
	svc := newTestServiceWithRedirectMode("implicit")

	add := doSigned(t, svc, testAPIPath("/domains/add"), map[string]string{
		"domain": "go.example.com",
	})
	if add.Code != http.StatusOK {
		t.Fatalf("add status = %d, want %d; body: %s", add.Code, http.StatusOK, add.Body.String())
	}

	create := doSigned(t, svc, testAPIPath("/create"), map[string]string{
		"domain": "go.example.com",
		"code":   "abc",
		"url":    "https://example.com/page?from=target",
	})
	if create.Code != http.StatusOK {
		t.Fatalf("create status = %d, want %d; body: %s", create.Code, http.StatusOK, create.Body.String())
	}

	req := httptest.NewRequest(http.MethodGet, "http://go.example.com/abc?uid=123&from=request", nil)
	res := httptest.NewRecorder()
	svc.ServeHTTP(res, req)

	if res.Code != http.StatusOK {
		t.Fatalf("redirect status = %d, want %d; body: %s", res.Code, http.StatusOK, res.Body.String())
	}
	if got := res.Header().Get("Location"); got != "" {
		t.Fatalf("Location = %q, want empty", got)
	}
	body := res.Body.String()
	if !strings.Contains(body, `location.replace("https://example.com/page?from=target\u0026uid=123")`) {
		t.Fatalf("body missing location.replace target: %s", body)
	}
	if !strings.Contains(body, "0;url=https://example.com/page?from=target&amp;uid=123") {
		t.Fatalf("body missing meta refresh target: %s", body)
	}
}

func TestFrameRedirectReturnsEncryptedIframe(t *testing.T) {
	svc := newTestServiceWithRedirectMode("frame")

	add := doSigned(t, svc, testAPIPath("/domains/add"), map[string]string{
		"domain": "go.example.com",
	})
	if add.Code != http.StatusOK {
		t.Fatalf("add status = %d, want %d; body: %s", add.Code, http.StatusOK, add.Body.String())
	}

	target := "https://landing.example.com/page?x=1&y=2"
	create := doSigned(t, svc, testAPIPath("/create"), map[string]string{
		"domain": "go.example.com",
		"code":   "abc",
		"url":    target,
	})
	if create.Code != http.StatusOK {
		t.Fatalf("create status = %d, want %d; body: %s", create.Code, http.StatusOK, create.Body.String())
	}

	req := httptest.NewRequest(http.MethodGet, "http://go.example.com/abc?uid=123", nil)
	res := httptest.NewRecorder()
	svc.ServeHTTP(res, req)

	if res.Code != http.StatusOK {
		t.Fatalf("redirect status = %d, want %d; body: %s", res.Code, http.StatusOK, res.Body.String())
	}
	body := res.Body.String()
	if strings.Contains(body, "landing.example.com") || strings.Contains(body, target) {
		t.Fatalf("body leaks target URL: %s", body)
	}
	frameURL := extractFrameURL(t, body)
	if !strings.HasPrefix(frameURL, "/_frame?to=") {
		t.Fatalf("frame src = %q, want encrypted frame endpoint", frameURL)
	}

	frameReq := httptest.NewRequest(http.MethodGet, "http://go.example.com"+frameURL, nil)
	frameRes := httptest.NewRecorder()
	svc.ServeHTTP(frameRes, frameReq)

	if frameRes.Code != http.StatusFound {
		t.Fatalf("frame status = %d, want %d; body: %s", frameRes.Code, http.StatusFound, frameRes.Body.String())
	}
	if got := frameRes.Header().Get("Location"); got != "https://landing.example.com/page?uid=123&x=1&y=2" {
		t.Fatalf("Location = %q, want %q", got, "https://landing.example.com/page?uid=123&x=1&y=2")
	}
}

func TestFrameRedirectUsesUpstreamTitle(t *testing.T) {
	var hits int
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<!doctype html><html><head><title>活动落地页 &amp; 测试</title></head><body>ok</body></html>`))
	}))
	defer upstream.Close()

	_, router := newTestFrameTitleService(t, upstream.Client(), 2*time.Second)

	add := doSigned(t, router, testAPIPath("/domains/add"), map[string]string{
		"domain": "go.example.com",
	})
	if add.Code != http.StatusOK {
		t.Fatalf("add status = %d, want %d; body: %s", add.Code, http.StatusOK, add.Body.String())
	}
	create := doSigned(t, router, testAPIPath("/create"), map[string]string{
		"domain": "go.example.com",
		"code":   "abc",
		"url":    upstream.URL + "/land",
	})
	if create.Code != http.StatusOK {
		t.Fatalf("create status = %d, want %d; body: %s", create.Code, http.StatusOK, create.Body.String())
	}

	req := httptest.NewRequest(http.MethodGet, "http://go.example.com/abc", nil)
	res := httptest.NewRecorder()
	router.ServeHTTP(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body: %s", res.Code, http.StatusOK, res.Body.String())
	}
	body := res.Body.String()
	if !strings.Contains(body, "<title>活动落地页 &amp; 测试</title>") {
		t.Fatalf("body missing upstream title: %s", body)
	}
	if strings.Contains(body, upstream.URL) || strings.Contains(body, "127.0.0.1") {
		t.Fatalf("body leaks upstream URL: %s", body)
	}

	// cache: second hit should not re-fetch
	res2 := httptest.NewRecorder()
	router.ServeHTTP(res2, req)
	if hits != 1 {
		t.Fatalf("upstream hits = %d, want 1 (cached)", hits)
	}
}

func TestFrameRedirectTitleFallsBackOnTimeout(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(200 * time.Millisecond)
		_, _ = w.Write([]byte(`<title>too late</title>`))
	}))
	defer upstream.Close()

	client := &http.Client{Timeout: 50 * time.Millisecond}
	_, router := newTestFrameTitleService(t, client, 50*time.Millisecond)

	add := doSigned(t, router, testAPIPath("/domains/add"), map[string]string{
		"domain": "go.example.com",
	})
	if add.Code != http.StatusOK {
		t.Fatalf("add status = %d", add.Code)
	}
	create := doSigned(t, router, testAPIPath("/create"), map[string]string{
		"domain": "go.example.com",
		"code":   "abc",
		"url":    upstream.URL,
	})
	if create.Code != http.StatusOK {
		t.Fatalf("create status = %d", create.Code)
	}

	req := httptest.NewRequest(http.MethodGet, "http://go.example.com/abc", nil)
	res := httptest.NewRecorder()
	router.ServeHTTP(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("status = %d; body: %s", res.Code, res.Body.String())
	}
	if !strings.Contains(res.Body.String(), `<title></title>`) {
		t.Fatalf("want empty title fallback, got: %s", res.Body.String())
	}
	if strings.Contains(res.Body.String(), "too late") {
		t.Fatalf("should not use slow upstream title: %s", res.Body.String())
	}
	if strings.Contains(res.Body.String(), "go.example.com") {
		t.Fatalf("should not fall back to host title: %s", res.Body.String())
	}
}

func TestExtractHTMLTitle(t *testing.T) {
	got := extractHTMLTitle([]byte(`<html><title>  Hello &amp; World  </title></html>`))
	if got != "Hello & World" {
		t.Fatalf("got %q", got)
	}
}

func TestExtractHTMLTitleEmptyDoesNotUseOG(t *testing.T) {
	raw := []byte(`<!doctype html><html><head><title></title>
<meta property="og:title" content="长乐，一站式体育聊球">
<meta property="og:description" content="不要用这个">
</head><body></body></html>`)
	got := extractHTMLTitle(raw)
	if got != "" {
		t.Fatalf("empty <title> must stay empty, got %q", got)
	}
}

func TestExtractHTMLTitleRejectsAttributeFragment(t *testing.T) {
	// Broken markup can leave attribute garbage inside <title>, as seen in production.
	raw := []byte(`<html><head><link rel="stylesheet" href="a.css"><title>" rel="stylesh</title></head></html>`)
	got := extractHTMLTitle(raw)
	if !isPlausiblePageTitle(got) {
		return
	}
	t.Fatalf("should reject attribute fragment title, got %q", got)
}

func TestIsPlausiblePageTitle(t *testing.T) {
	if isPlausiblePageTitle(`" rel="stylesh`) {
		t.Fatal("expected reject for stylesheet fragment")
	}
	if !isPlausiblePageTitle(`推店 - APP`) {
		t.Fatal("expected accept for Chinese app title")
	}
}

func TestLookupTargetTitleFollowsRedirectsAndGBK(t *testing.T) {
	final := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=gb2312")
		// "推店 - APP" in GBK
		_, _ = w.Write([]byte("<html><head><title>\xcd\xc6\xb5\xea - APP</title></head><body>ok</body></html>"))
	}))
	defer final.Close()

	hop := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, final.URL+"/land", http.StatusFound)
	}))
	defer hop.Close()

	svc, _ := newTestFrameTitleService(t, newTitleHTTPClient(2*time.Second), 2*time.Second)
	got := svc.lookupTargetTitle(hop.URL + "/start")
	if got != "推店 - APP" {
		t.Fatalf("title = %q, want %q", got, "推店 - APP")
	}
}

func TestLookupTargetTitleRejectsBogusCachedAsEmpty(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<!doctype html><html><head><title>" rel="stylesh</title></head><body>x</body></html>`))
	}))
	defer upstream.Close()

	svc, _ := newTestFrameTitleService(t, newTitleHTTPClient(2*time.Second), 2*time.Second)
	got := svc.lookupTargetTitle(upstream.URL)
	if got != "" {
		t.Fatalf("want empty title for bogus upstream, got %q", got)
	}
}

func TestSPATitleFromMetaAndDocumentTitle(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		// Unquoted src like real Vue CLI builds; chunk is lazy (not in HTML).
		_, _ = w.Write([]byte(`<!doctype html><html><head><title></title>
<script type=text/javascript src=/static/js/manifest.aaa.js></script>
<script type=text/javascript src=/static/js/app.abc.js></script>
</head><body></body></html>`))
	})
	mux.HandleFunc("/static/js/manifest.aaa.js", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`n.src=d.p+"static/js/"+e+"."+{0:"d9ce0cf9",1:"e670142c",6:"a934cc08"}[e]+".js"`))
	})
	mux.HandleFunc("/static/js/app.abc.js", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`webpackJsonp([0],{"./attendance":["4mxk",0,6],"./shareQrcode":["x",0,1]});
routes=[{path:"/shareQrcode",name:"shareQrcode",component:(0,r._import)("shareQrcode"),meta:{title:"分享二维码"}},
{path:"/attendance",name:"attendance",component:(0,r._import)("attendance")},
{path:"/tutorial",name:"tutorial",component:(0,r._import)("testFlight"),mata:{title:"TF教程"}}];`))
	})
	mux.HandleFunc("/static/js/6.a934cc08.js", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`mounted:function(){document.title="每日签到",this.currentDate=new Date}`))
	})
	upstream := httptest.NewServer(mux)
	defer upstream.Close()

	svc, _ := newTestFrameTitleService(t, newTitleHTTPClient(3*time.Second), 3*time.Second)

	got := svc.lookupTargetTitle(upstream.URL + "/attendance?memberId=1")
	if got != "每日签到" {
		t.Fatalf("attendance title = %q, want 每日签到", got)
	}
	got = svc.lookupTargetTitle(upstream.URL + "/shareQrcode")
	if got != "分享二维码" {
		t.Fatalf("share title = %q, want 分享二维码", got)
	}
	got = svc.lookupTargetTitle(upstream.URL + "/tutorial")
	if got != "TF教程" {
		t.Fatalf("mata title = %q, want TF教程", got)
	}
	got = svc.lookupTargetTitle(upstream.URL + "/unknown")
	if got != "" {
		t.Fatalf("unknown path should be empty, got %q", got)
	}
}

func TestFrameForwardUsesSPATitle(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<!doctype html><html><head><title></title>
<script type=text/javascript src=/static/js/manifest.aaa.js></script>
<script type=text/javascript src=/static/js/app.abc.js></script>
</head><body>spa</body></html>`))
	})
	mux.HandleFunc("/static/js/manifest.aaa.js", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`n.src=d.p+"static/js/"+e+"."+{6:"a934cc08"}[e]+".js"`))
	})
	mux.HandleFunc("/static/js/app.abc.js", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"./attendance":["4mxk",0,6]};[{path:"/attendance",name:"attendance",component:(0,r._import)("attendance")}]`))
	})
	mux.HandleFunc("/static/js/6.a934cc08.js", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`mounted:function(){document.title="每日签到"}`))
	})
	upstream := httptest.NewServer(mux)
	defer upstream.Close()

	_, router := newTestFrameTitleService(t, upstream.Client(), 3*time.Second)

	addDomain := doSigned(t, router, testAPIPath("/domains/add"), map[string]string{
		"domain": "src.example.com",
	})
	if addDomain.Code != http.StatusOK {
		t.Fatalf("add domain: %s", addDomain.Body.String())
	}
	addForward := doSigned(t, router, testAPIPath("/forwards/add"), map[string]string{
		"domain": "src.example.com",
		"target": upstream.URL,
	})
	if addForward.Code != http.StatusOK {
		t.Fatalf("add forward: %s", addForward.Body.String())
	}

	req := httptest.NewRequest(http.MethodGet, "http://src.example.com/attendance?memberId=904", nil)
	res := httptest.NewRecorder()
	router.ServeHTTP(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", res.Code, res.Body.String())
	}
	if !strings.Contains(res.Body.String(), "<title>每日签到</title>") {
		t.Fatalf("want SPA title, got: %s", res.Body.String())
	}
}

func TestForwardPreservesPathAndQuery(t *testing.T) {
	svc := newTestService()

	addDomain := doSigned(t, svc, testAPIPath("/domains/add"), map[string]string{
		"domain": "src.example.com",
	})
	if addDomain.Code != http.StatusOK {
		t.Fatalf("add domain status = %d, want %d; body: %s", addDomain.Code, http.StatusOK, addDomain.Body.String())
	}

	addForward := doSigned(t, svc, testAPIPath("/forwards/add"), map[string]string{
		"domain": "src.example.com",
		"target": "https://dst.example.com",
	})
	if addForward.Code != http.StatusOK {
		t.Fatalf("add forward status = %d, want %d; body: %s", addForward.Code, http.StatusOK, addForward.Body.String())
	}

	req := httptest.NewRequest(http.MethodGet, "http://src.example.com/attendance?memberId=402453&sid=abc", nil)
	res := httptest.NewRecorder()
	svc.ServeHTTP(res, req)

	if res.Code != http.StatusFound {
		t.Fatalf("redirect status = %d, want %d; body: %s", res.Code, http.StatusFound, res.Body.String())
	}
	if got := res.Header().Get("Location"); got != "https://dst.example.com/attendance?memberId=402453&sid=abc" {
		t.Fatalf("Location = %q, want %q", got, "https://dst.example.com/attendance?memberId=402453&sid=abc")
	}
}

func TestForwardFrameModeHidesTargetDomain(t *testing.T) {
	svc := newTestServiceWithRedirectMode("frame")

	addDomain := doSigned(t, svc, testAPIPath("/domains/add"), map[string]string{
		"domain": "src.example.com",
	})
	if addDomain.Code != http.StatusOK {
		t.Fatalf("add domain status = %d, want %d; body: %s", addDomain.Code, http.StatusOK, addDomain.Body.String())
	}

	addForward := doSigned(t, svc, testAPIPath("/forwards/add"), map[string]string{
		"domain": "src.example.com",
		"target": "https://dst.example.com",
	})
	if addForward.Code != http.StatusOK {
		t.Fatalf("add forward status = %d, want %d; body: %s", addForward.Code, http.StatusOK, addForward.Body.String())
	}

	req := httptest.NewRequest(http.MethodGet, "http://src.example.com/attendance?memberId=1", nil)
	res := httptest.NewRecorder()
	svc.ServeHTTP(res, req)

	if res.Code != http.StatusOK {
		t.Fatalf("redirect status = %d, want %d; body: %s", res.Code, http.StatusOK, res.Body.String())
	}
	body := res.Body.String()
	if strings.Contains(body, "dst.example.com") {
		t.Fatalf("body leaks target domain: %s", body)
	}
}

func TestShortlinkTakesPriorityOverForward(t *testing.T) {
	svc := newTestService()

	addDomain := doSigned(t, svc, testAPIPath("/domains/add"), map[string]string{
		"domain": "src.example.com",
	})
	if addDomain.Code != http.StatusOK {
		t.Fatalf("add domain status = %d, want %d; body: %s", addDomain.Code, http.StatusOK, addDomain.Body.String())
	}

	addForward := doSigned(t, svc, testAPIPath("/forwards/add"), map[string]string{
		"domain": "src.example.com",
		"target": "https://dst.example.com",
	})
	if addForward.Code != http.StatusOK {
		t.Fatalf("add forward status = %d, want %d; body: %s", addForward.Code, http.StatusOK, addForward.Body.String())
	}

	create := doSigned(t, svc, testAPIPath("/create"), map[string]string{
		"domain": "src.example.com",
		"code":   "attendance",
		"url":    "https://short.example.com/page",
	})
	if create.Code != http.StatusOK {
		t.Fatalf("create status = %d, want %d; body: %s", create.Code, http.StatusOK, create.Body.String())
	}

	req := httptest.NewRequest(http.MethodGet, "http://src.example.com/attendance?memberId=1", nil)
	res := httptest.NewRecorder()
	svc.ServeHTTP(res, req)

	if res.Code != http.StatusFound {
		t.Fatalf("redirect status = %d, want %d; body: %s", res.Code, http.StatusFound, res.Body.String())
	}
	if got := res.Header().Get("Location"); got != "https://short.example.com/page?memberId=1" {
		t.Fatalf("Location = %q, want %q", got, "https://short.example.com/page?memberId=1")
	}
}

func TestForwardRequiresAllowedDomain(t *testing.T) {
	svc := newTestService()

	res := doSigned(t, svc, testAPIPath("/forwards/add"), map[string]string{
		"domain": "src.example.com",
		"target": "https://dst.example.com",
	})
	if res.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d; body: %s", res.Code, http.StatusForbidden, res.Body.String())
	}
}

func TestRootPathReturnsNotFoundWithoutForward(t *testing.T) {
	svc := newTestService()

	addDomain := doSigned(t, svc, testAPIPath("/domains/add"), map[string]string{
		"domain": "go.example.com",
	})
	if addDomain.Code != http.StatusOK {
		t.Fatalf("add domain status = %d, want %d; body: %s", addDomain.Code, http.StatusOK, addDomain.Body.String())
	}

	req := httptest.NewRequest(http.MethodGet, "http://go.example.com/", nil)
	res := httptest.NewRecorder()
	svc.ServeHTTP(res, req)

	if res.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want %d; body: %s", res.Code, http.StatusNotFound, res.Body.String())
	}
}

func TestRootPathForwardStillRedirects(t *testing.T) {
	svc := newTestService()

	addDomain := doSigned(t, svc, testAPIPath("/domains/add"), map[string]string{
		"domain": "src.example.com",
	})
	if addDomain.Code != http.StatusOK {
		t.Fatalf("add domain status = %d, want %d; body: %s", addDomain.Code, http.StatusOK, addDomain.Body.String())
	}

	addForward := doSigned(t, svc, testAPIPath("/forwards/add"), map[string]string{
		"domain": "src.example.com",
		"target": "https://dst.example.com",
	})
	if addForward.Code != http.StatusOK {
		t.Fatalf("add forward status = %d, want %d; body: %s", addForward.Code, http.StatusOK, addForward.Body.String())
	}

	req := httptest.NewRequest(http.MethodGet, "http://src.example.com/", nil)
	res := httptest.NewRecorder()
	svc.ServeHTTP(res, req)

	if res.Code != http.StatusFound {
		t.Fatalf("redirect status = %d, want %d; body: %s", res.Code, http.StatusFound, res.Body.String())
	}
	if got := res.Header().Get("Location"); got != "https://dst.example.com/" {
		t.Fatalf("Location = %q, want %q", got, "https://dst.example.com/")
	}
}

func TestStatsRecordsShortlinkHits(t *testing.T) {
	svc := newTestServiceWithRedirectMode("302")

	add := doSigned(t, svc, testAPIPath("/domains/add"), map[string]string{
		"domain": "go.example.com",
	})
	if add.Code != http.StatusOK {
		t.Fatalf("add status = %d, want %d; body: %s", add.Code, http.StatusOK, add.Body.String())
	}
	create := doSigned(t, svc, testAPIPath("/create"), map[string]string{
		"domain": "go.example.com",
		"code":   "abc",
		"url":    "https://example.com/page",
	})
	if create.Code != http.StatusOK {
		t.Fatalf("create status = %d, want %d; body: %s", create.Code, http.StatusOK, create.Body.String())
	}

	for i := 0; i < 3; i++ {
		req := httptest.NewRequest(http.MethodGet, "http://go.example.com/abc", nil)
		res := httptest.NewRecorder()
		svc.ServeHTTP(res, req)
		if res.Code != http.StatusFound {
			t.Fatalf("redirect status = %d, want %d", res.Code, http.StatusFound)
		}
	}

	stats := doSigned(t, svc, testAPIPath("/stats/list"), map[string]string{
		"domain": "go.example.com",
	})
	if stats.Code != http.StatusOK {
		t.Fatalf("stats status = %d, want %d; body: %s", stats.Code, http.StatusOK, stats.Body.String())
	}
	var payload struct {
		Day        string `json:"day"`
		Shortlinks []struct {
			Domain string `json:"domain"`
			Code   string `json:"code"`
			Total  int64  `json:"total"`
			Today  int64  `json:"today"`
		} `json:"shortlinks"`
	}
	if err := json.Unmarshal(stats.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode stats: %v", err)
	}
	if payload.Day == "" {
		t.Fatal("expected day")
	}
	if len(payload.Shortlinks) != 1 {
		t.Fatalf("shortlinks = %+v", payload.Shortlinks)
	}
	got := payload.Shortlinks[0]
	if got.Domain != "go.example.com" || got.Code != "abc" {
		t.Fatalf("stat identity = %+v", got)
	}
	if got.Total != 3 || got.Today != 3 {
		t.Fatalf("total/today = %d/%d, want 3/3", got.Total, got.Today)
	}
}

func TestAdminCanQueryAndDeleteLinkForRemovedDomain(t *testing.T) {
	svc, redis := newTestServiceWithRedis()
	ctx := context.Background()
	if err := redis.Set(ctx, shortlinkKey("old.example.com", "abc"), "https://example.com/page"); err != nil {
		t.Fatal(err)
	}

	query := doSigned(t, svc, testAPIPath("/query"), map[string]string{
		"domain": "old.example.com",
		"code":   "abc",
	})
	if query.Code != http.StatusOK {
		t.Fatalf("query status = %d, want %d; body: %s", query.Code, http.StatusOK, query.Body.String())
	}

	del := doSigned(t, svc, testAPIPath("/delete"), map[string]string{
		"domain": "old.example.com",
		"code":   "abc",
	})
	if del.Code != http.StatusOK {
		t.Fatalf("delete status = %d, want %d; body: %s", del.Code, http.StatusOK, del.Body.String())
	}
	if _, ok, err := redis.Get(ctx, shortlinkKey("old.example.com", "abc")); err != nil {
		t.Fatal(err)
	} else if ok {
		t.Fatal("shortlink still exists after delete")
	}
}

func TestClientIPPrefersForwardedHeaders(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://go.example.com/abc", nil)
	req.RemoteAddr = "10.0.0.8:12345"
	req.Header.Set("X-Forwarded-For", "203.0.113.9, 10.0.0.8")
	req.Header.Set("X-Real-IP", "10.0.0.9")

	if got := clientIP(req); got != "203.0.113.9" {
		t.Fatalf("clientIP = %q, want %q", got, "203.0.113.9")
	}
}

func TestClientIPSupportsForwardedHeader(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://go.example.com/abc", nil)
	req.RemoteAddr = "10.0.0.8:12345"
	req.Header.Set("Forwarded", `for=198.51.100.7:8443;proto=https, for="[2001:db8::1]:4711"`)

	if got := clientIP(req); got != "198.51.100.7" {
		t.Fatalf("clientIP = %q, want %q", got, "198.51.100.7")
	}
}

func TestClientIPFallsBackToRemoteAddr(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://go.example.com/abc", nil)
	req.RemoteAddr = "198.51.100.10:54321"

	if got := clientIP(req); got != "198.51.100.10" {
		t.Fatalf("clientIP = %q, want %q", got, "198.51.100.10")
	}
}

func newTestService() http.Handler {
	handler, _ := newTestServiceWithRedis()
	return handler
}

func newTestServiceWithRedirectMode(redirectMode string) http.Handler {
	handler, _ := newTestServiceWithRedisAndRedirectMode(redirectMode)
	return handler
}

func newTestServiceWithRedis() (http.Handler, *redisclient.Client) {
	return newTestServiceWithRedisAndRedirectMode("")
}

func newTestServiceWithRedisAndRedirectMode(redirectMode string) (http.Handler, *redisclient.Client) {
	redis := redisclient.New(redisclient.Options{Addr: "memory"})
	verifier := security.NewVerifier(security.VerifierConfig{
		APIKey:        testAPIKey,
		APISecret:     testAPISecret,
		TimestampSkew: time.Minute,
		NonceTTL:      time.Minute,
		Redis:         redis,
	})
	svc := NewService(ServiceConfig{
		Redis:             redis,
		APIPrefix:         testAPIPrefix,
		RedirectMode:      redirectMode,
		FrameSecret:       testAPISecret,
		FrameTitleTimeout: -1, // disable title fetch in default unit tests
		Verifier:          verifier,
	})
	return svc.Router(), redis
}

func newTestFrameTitleService(t *testing.T, client *http.Client, timeout time.Duration) (*Service, http.Handler) {
	t.Helper()
	redis := redisclient.New(redisclient.Options{Addr: "memory"})
	verifier := security.NewVerifier(security.VerifierConfig{
		APIKey:        testAPIKey,
		APISecret:     testAPISecret,
		TimestampSkew: time.Minute,
		NonceTTL:      time.Minute,
		Redis:         redis,
	})
	svc := NewService(ServiceConfig{
		Redis:             redis,
		APIPrefix:         testAPIPrefix,
		RedirectMode:      "frame",
		FrameSecret:       testAPISecret,
		FrameTitleTimeout: timeout,
		TitleHTTPClient:   client,
		Verifier:          verifier,
	})
	return svc, svc.Router()
}

func testAPIPath(suffix string) string {
	return "/" + testAPIPrefix + "/api" + suffix
}

func extractFrameURL(t *testing.T, body string) string {
	t.Helper()

	const prefix = `<iframe src="`
	start := strings.Index(body, prefix)
	if start < 0 {
		t.Fatalf("body missing iframe: %s", body)
	}
	start += len(prefix)
	end := strings.Index(body[start:], `"`)
	if end < 0 {
		t.Fatalf("body has unterminated iframe src: %s", body)
	}
	frameURL, err := url.QueryUnescape(body[start : start+end])
	if err != nil {
		t.Fatalf("decode iframe src: %v", err)
	}
	return frameURL
}

func doSigned(t *testing.T, handler http.Handler, path string, payload any) *httptest.ResponseRecorder {
	t.Helper()

	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	ts := time.Now().Unix()
	nonce := path + "-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	sig := security.Sign(testAPIKey, int64String(ts), nonce, body, testAPISecret)

	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(security.HeaderAPIKey, testAPIKey)
	req.Header.Set(security.HeaderTimestamp, int64String(ts))
	req.Header.Set(security.HeaderNonce, nonce)
	req.Header.Set(security.HeaderSignature, sig)

	res := httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	return res
}

func int64String(v int64) string {
	return strconv.FormatInt(v, 10)
}
