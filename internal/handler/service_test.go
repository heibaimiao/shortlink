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
	if !strings.Contains(res.Body.String(), "<title>go.example.com</title>") {
		t.Fatalf("want host fallback title, got: %s", res.Body.String())
	}
	if strings.Contains(res.Body.String(), "too late") {
		t.Fatalf("should not use slow upstream title: %s", res.Body.String())
	}
}

func TestExtractHTMLTitle(t *testing.T) {
	got := extractHTMLTitle([]byte(`<html><title>  Hello &amp; World  </title></html>`))
	if got != "Hello & World" {
		t.Fatalf("got %q", got)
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
