package handler

import (
	"bytes"
	"context"
	"html"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	defaultFrameTitleTimeout = 2 * time.Second
	defaultFrameTitleCacheTTL = time.Hour
	frameTitleMaxBytes        = 64 << 10
)

type titleCacheEntry struct {
	title     string
	expiresAt time.Time
}

type titleCache struct {
	mu      sync.RWMutex
	entries map[string]titleCacheEntry
}

func newTitleCache() *titleCache {
	return &titleCache{entries: make(map[string]titleCacheEntry)}
}

func (c *titleCache) get(key string) (string, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	ent, ok := c.entries[key]
	if !ok || time.Now().After(ent.expiresAt) {
		return "", false
	}
	return ent.title, true
}

func (c *titleCache) set(key, title string, ttl time.Duration) {
	if ttl <= 0 || title == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries[key] = titleCacheEntry{title: title, expiresAt: time.Now().Add(ttl)}
}

func (s *Service) framePageTitle(fallback, target string) string {
	if s.frameTitleTimeout <= 0 {
		return fallback
	}
	title := s.lookupTargetTitle(target)
	if title == "" {
		return fallback
	}
	return title
}

func (s *Service) lookupTargetTitle(target string) string {
	target = strings.TrimSpace(target)
	if target == "" {
		return ""
	}
	parsed, err := url.ParseRequestURI(target)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return ""
	}
	cacheKey := parsed.String()
	if cached, ok := s.titleCache.get(cacheKey); ok {
		return cached
	}

	ctx, cancel := context.WithTimeout(context.Background(), s.frameTitleTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cacheKey, nil)
	if err != nil {
		return ""
	}
	req.Header.Set("User-Agent", "shortlink-gateway-title/1.0")
	req.Header.Set("Accept", "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8")

	resp, err := s.titleHTTPClient.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return ""
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if ct != "" && !strings.Contains(ct, "html") && !strings.Contains(ct, "text/plain") {
		return ""
	}

	limited := io.LimitReader(resp.Body, frameTitleMaxBytes)
	body, err := io.ReadAll(limited)
	if err != nil && err != io.EOF {
		return ""
	}
	title := extractHTMLTitle(body)
	if title == "" {
		return ""
	}
	s.titleCache.set(cacheKey, title, s.frameTitleCacheTTL)
	return title
}

func extractHTMLTitle(body []byte) string {
	lower := bytes.ToLower(body)
	start := bytes.Index(lower, []byte("<title"))
	if start < 0 {
		return ""
	}
	gt := bytes.IndexByte(lower[start:], '>')
	if gt < 0 {
		return ""
	}
	contentStart := start + gt + 1
	endRel := bytes.Index(lower[contentStart:], []byte("</title>"))
	if endRel < 0 {
		return ""
	}
	raw := body[contentStart : contentStart+endRel]
	title := strings.TrimSpace(html.UnescapeString(string(raw)))
	title = strings.Join(strings.Fields(title), " ")
	if title == "" || !utf8.ValidString(title) {
		return ""
	}
	if runes := []rune(title); len(runes) > 200 {
		title = string(runes[:200])
	}
	return title
}

func newTitleHTTPClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = defaultFrameTitleTimeout
	}
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return http.ErrUseLastResponse
			}
			if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
}
