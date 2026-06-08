package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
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

func newTestServiceWithRedis() (http.Handler, *redisclient.Client) {
	redis := redisclient.New(redisclient.Options{Addr: "memory"})
	verifier := security.NewVerifier(security.VerifierConfig{
		APIKey:        testAPIKey,
		APISecret:     testAPISecret,
		TimestampSkew: time.Minute,
		NonceTTL:      time.Minute,
		Redis:         redis,
	})
	svc := NewService(ServiceConfig{
		Redis:    redis,
		Verifier: verifier,
	})
	return svc.Router(), redis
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
