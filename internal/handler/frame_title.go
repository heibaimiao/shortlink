package handler

import (
	"bytes"
	"context"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/html/charset"
)

const (
	defaultFrameTitleTimeout  = 5 * time.Second
	defaultFrameTitleCacheTTL = time.Hour
	frameTitleMaxBytes        = 64 << 10
)

var (
	htmlTitleRe = regexp.MustCompile(`(?is)<title[^>]*>([^<]*)</title>`)
)

type titleCacheEntry struct {
	title     string
	expiresAt time.Time
	hasTitle  bool // distinguishes miss vs cached empty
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
	if ttl <= 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries[key] = titleCacheEntry{title: title, expiresAt: time.Now().Add(ttl), hasTitle: true}
}

// framePageTitle returns the upstream page title for the frame shell.
// If nothing usable is found, it returns empty (no host fallback).
func (s *Service) framePageTitle(target string) string {
	if s.frameTitleTimeout <= 0 {
		return ""
	}
	return s.lookupTargetTitle(target)
}

func titleCacheKey(u *url.URL) string {
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	return u.Scheme + "://" + u.Host + path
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
	cacheKey := titleCacheKey(parsed)
	if cached, ok := s.titleCache.get(cacheKey); ok {
		return cached
	}

	ctx, cancel := context.WithTimeout(context.Background(), s.frameTitleTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return ""
	}
	// Use a normal browser UA; many landing pages return different HTML to bot UAs.
	req.Header.Set("User-Agent", "Mozilla/5.0 (iPhone; CPU iPhone OS 16_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.0 Mobile/15E148 Safari/604.1")
	req.Header.Set("Accept", "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "zh-CN,zh;q=0.9,en;q=0.8")

	resp, err := s.titleHTTPClient.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return ""
	}
	ct := resp.Header.Get("Content-Type")
	ctLower := strings.ToLower(ct)
	if ctLower != "" && !strings.Contains(ctLower, "html") && !strings.Contains(ctLower, "text/plain") && !strings.Contains(ctLower, "text/xml") {
		return ""
	}

	limited := io.LimitReader(resp.Body, frameTitleMaxBytes)
	decoded, err := io.ReadAll(decodeHTMLBody(limited, ct))
	if err != nil && err != io.EOF {
		return ""
	}

	finalURL := parsed
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL
	}

	title := extractHTMLTitle(decoded)
	if !isPlausiblePageTitle(title) {
		title = s.lookupSPATitle(ctx, finalURL, decoded)
	}
	if !isPlausiblePageTitle(title) {
		title = ""
	}
	s.titleCache.set(titleCacheKey(finalURL), title, s.frameTitleCacheTTL)
	if finalURL.String() != parsed.String() {
		s.titleCache.set(cacheKey, title, s.frameTitleCacheTTL)
	}
	return title
}

func decodeHTMLBody(r io.Reader, contentType string) io.Reader {
	reader, err := charset.NewReader(r, contentType)
	if err != nil {
		return r
	}
	return reader
}

func extractHTMLTitle(body []byte) string {
	if len(body) == 0 {
		return ""
	}
	// Only use <title>...</title>. Do not fill from og:* / host / other meta.
	if m := htmlTitleRe.FindSubmatch(body); len(m) == 2 {
		return normalizeTitle(string(m[1]))
	}
	// Unusual markup: first well-formed title span.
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
	return normalizeTitle(string(body[contentStart : contentStart+endRel]))
}

func normalizeTitle(raw string) string {
	title := strings.TrimSpace(html.UnescapeString(raw))
	title = strings.Join(strings.Fields(title), " ")
	if title == "" || !utf8.ValidString(title) {
		return ""
	}
	if runes := []rune(title); len(runes) > 80 {
		title = string(runes[:80])
	}
	return title
}

func isPlausiblePageTitle(title string) bool {
	title = strings.TrimSpace(title)
	if title == "" || len([]rune(title)) < 1 {
		return false
	}
	lower := strings.ToLower(title)
	// Reject fragments accidentally parsed from nearby HTML attributes.
	badSnippets := []string{
		`rel=`, `stylesheet`, `href=`, `http-equiv`, `<`, `>`, `content=`,
		`name=`, `type=`, `src=`, `function`, `var `, `=>{`,
	}
	for _, bad := range badSnippets {
		if strings.Contains(lower, bad) {
			return false
		}
	}
	if strings.Count(title, `"`) >= 2 || strings.Count(title, `'`) >= 2 {
		return false
	}
	letters := 0
	for _, r := range title {
		if unicode.IsLetter(r) || unicode.IsNumber(r) {
			letters++
		}
	}
	return letters > 0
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
