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
)

func TestCreateRequiresAllowedDomain(t *testing.T) {
	svc := newTestService()

	res := doSigned(t, svc, "/api/create", map[string]string{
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

	req := httptest.NewRequest(http.MethodGet, "http://go.example.com/api/domains/list", nil)
	res := httptest.NewRecorder()
	svc.ServeHTTP(res, req)

	if res.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want %d; body: %s", res.Code, http.StatusNotFound, res.Body.String())
	}
}

func TestUnsignedAPIPostReturnsNotFound(t *testing.T) {
	svc := newTestService()

	req := httptest.NewRequest(http.MethodPost, "http://go.example.com/api/domains/list", strings.NewReader("{}"))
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

	req := httptest.NewRequest(http.MethodOptions, "http://go.example.com/api/domains/list", nil)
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

	add := doSigned(t, svc, "/api/domains/add", map[string]string{
		"domain": "go.example.com",
	})
	if add.Code != http.StatusOK {
		t.Fatalf("add status = %d, want %d; body: %s", add.Code, http.StatusOK, add.Body.String())
	}

	create := doSigned(t, svc, "/api/create", map[string]string{
		"domain": "go.example.com",
		"code":   "abc",
		"url":    "https://example.com/page",
	})
	if create.Code != http.StatusOK {
		t.Fatalf("create status = %d, want %d; body: %s", create.Code, http.StatusOK, create.Body.String())
	}

	req := httptest.NewRequest(http.MethodGet, "http://go.example.com/abc", nil)
	res := httptest.NewRecorder()
	svc.ServeHTTP(res, req)

	if res.Code != http.StatusFound {
		t.Fatalf("redirect status = %d, want %d; body: %s", res.Code, http.StatusFound, res.Body.String())
	}
	if got := res.Header().Get("Location"); got != "https://example.com/page" {
		t.Fatalf("Location = %q, want %q", got, "https://example.com/page")
	}
}

func TestImplicitRedirectReturnsHTML(t *testing.T) {
	svc := newTestServiceWithRedirectMode("implicit")

	add := doSigned(t, svc, "/api/domains/add", map[string]string{
		"domain": "go.example.com",
	})
	if add.Code != http.StatusOK {
		t.Fatalf("add status = %d, want %d; body: %s", add.Code, http.StatusOK, add.Body.String())
	}

	create := doSigned(t, svc, "/api/create", map[string]string{
		"domain": "go.example.com",
		"code":   "abc",
		"url":    "https://example.com/page?x=1&y=2",
	})
	if create.Code != http.StatusOK {
		t.Fatalf("create status = %d, want %d; body: %s", create.Code, http.StatusOK, create.Body.String())
	}

	req := httptest.NewRequest(http.MethodGet, "http://go.example.com/abc", nil)
	res := httptest.NewRecorder()
	svc.ServeHTTP(res, req)

	if res.Code != http.StatusOK {
		t.Fatalf("redirect status = %d, want %d; body: %s", res.Code, http.StatusOK, res.Body.String())
	}
	if got := res.Header().Get("Location"); got != "" {
		t.Fatalf("Location = %q, want empty", got)
	}
	body := res.Body.String()
	if !strings.Contains(body, `location.replace("https://example.com/page?x=1\u0026y=2")`) {
		t.Fatalf("body missing location.replace target: %s", body)
	}
	if !strings.Contains(body, "0;url=https://example.com/page?x=1&amp;y=2") {
		t.Fatalf("body missing meta refresh target: %s", body)
	}
}

func TestFrameRedirectReturnsEncryptedIframe(t *testing.T) {
	svc := newTestServiceWithRedirectMode("frame")

	add := doSigned(t, svc, "/api/domains/add", map[string]string{
		"domain": "go.example.com",
	})
	if add.Code != http.StatusOK {
		t.Fatalf("add status = %d, want %d; body: %s", add.Code, http.StatusOK, add.Body.String())
	}

	target := "https://landing.example.com/page?x=1&y=2"
	create := doSigned(t, svc, "/api/create", map[string]string{
		"domain": "go.example.com",
		"code":   "abc",
		"url":    target,
	})
	if create.Code != http.StatusOK {
		t.Fatalf("create status = %d, want %d; body: %s", create.Code, http.StatusOK, create.Body.String())
	}

	req := httptest.NewRequest(http.MethodGet, "http://go.example.com/abc", nil)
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
	if got := frameRes.Header().Get("Location"); got != target {
		t.Fatalf("Location = %q, want %q", got, target)
	}
}

func TestAdminCanQueryAndDeleteLinkForRemovedDomain(t *testing.T) {
	svc, redis := newTestServiceWithRedis()
	ctx := context.Background()
	if err := redis.Set(ctx, shortlinkKey("old.example.com", "abc"), "https://example.com/page"); err != nil {
		t.Fatal(err)
	}

	query := doSigned(t, svc, "/api/query", map[string]string{
		"domain": "old.example.com",
		"code":   "abc",
	})
	if query.Code != http.StatusOK {
		t.Fatalf("query status = %d, want %d; body: %s", query.Code, http.StatusOK, query.Body.String())
	}

	del := doSigned(t, svc, "/api/delete", map[string]string{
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
		Redis:        redis,
		RedirectMode: redirectMode,
		FrameSecret:  testAPISecret,
		Verifier:     verifier,
	})
	return svc.Router(), redis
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
