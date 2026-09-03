package handler

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	spaScriptMaxBytes   = 2 << 20 // 2MB per script
	spaMaxScripts       = 12
	spaMaxExtraChunks   = 6
	spaRouteCacheTTLMul = 1 // use same TTL as frame title cache
)

var (
	// Quoted or unquoted src= (Vue CLI HTML often omits quotes).
	scriptSrcRe = regexp.MustCompile(`(?is)<script[^>]+src=(?:["']([^"']+)["']|([^\s>]+))`)
	// Vue-router style: path first, optional meta/mata.title later in the object.
	routePathTitleRe = regexp.MustCompile(`(?s)\{path:\s*["'](/[^"']*)["'][^}]{0,500}(?:meta|mata)\s*:\s*\{\s*title\s*:\s*["']([^"']+)["']`)
	routeTitlePathRe = regexp.MustCompile(`(?s)(?:meta|mata)\s*:\s*\{\s*title\s*:\s*["']([^"']+)["'][^}]{0,200}path:\s*["'](/[^"']*)["']`)
	routePathNameRe  = regexp.MustCompile(`path:\s*["'](/[^"']*)["']\s*,\s*name:\s*["']([^"']+)["']`)
	routePathImportRe = regexp.MustCompile(`path:\s*["'](/[^"']*)["'][^}]{0,300}_import\)\(\s*["']([^"']+)["']`)
	// webpack async map: "./attendance":["4mxk",0,6] — chunk id is the last number.
	webpackChunkRe = regexp.MustCompile(`["']\./([^"']+)["']\s*:\s*\[([^\]]+)\]`)
	chunkHashMapRe = regexp.MustCompile(`(?:\{|,)(\d+):"([a-f0-9]{8,})"`)
	docTitleRe     = regexp.MustCompile(`document\.title\s*=\s*["']([^"']+)["']`)
	chunkFileRe    = regexp.MustCompile(`(?:^|/)(\d+)\.[^/]+\.js(?:\?|$)`)
)

type spaRouteCache struct {
	mu      sync.RWMutex
	entries map[string]spaRouteCacheEntry
}

type spaRouteCacheEntry struct {
	routes    map[string]string // path -> title
	expiresAt time.Time
}

func newSPARouteCache() *spaRouteCache {
	return &spaRouteCache{entries: make(map[string]spaRouteCacheEntry)}
}

func (c *spaRouteCache) get(origin string) (map[string]string, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	ent, ok := c.entries[origin]
	if !ok || time.Now().After(ent.expiresAt) {
		return nil, false
	}
	return ent.routes, true
}

func (c *spaRouteCache) set(origin string, routes map[string]string, ttl time.Duration) {
	if ttl <= 0 || origin == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries[origin] = spaRouteCacheEntry{routes: routes, expiresAt: time.Now().Add(ttl)}
}

func (c *spaRouteCache) merge(origin string, add map[string]string, ttl time.Duration) map[string]string {
	if origin == "" || len(add) == 0 {
		routes, _ := c.get(origin)
		return routes
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	ent, ok := c.entries[origin]
	if !ok || time.Now().After(ent.expiresAt) {
		ent = spaRouteCacheEntry{routes: make(map[string]string)}
	}
	if ent.routes == nil {
		ent.routes = make(map[string]string)
	}
	for p, title := range add {
		if isPlausiblePageTitle(title) {
			ent.routes[p] = title
		}
	}
	if ttl > 0 {
		ent.expiresAt = time.Now().Add(ttl)
	}
	c.entries[origin] = ent
	return ent.routes
}

func matchSPAPathTitle(routes map[string]string, reqPath string) string {
	if len(routes) == 0 {
		return ""
	}
	reqPath = normalizeSPAPath(reqPath)
	if title, ok := routes[reqPath]; ok {
		return title
	}
	// Longest prefix match: /attendance/xxx -> /attendance
	bestPath := ""
	bestTitle := ""
	for p, title := range routes {
		if p == "/" {
			continue
		}
		if reqPath == p || strings.HasPrefix(reqPath, strings.TrimSuffix(p, "/")+"/") {
			if len(p) > len(bestPath) {
				bestPath = p
				bestTitle = title
			}
		}
	}
	if bestTitle != "" {
		return bestTitle
	}
	// No root "/" fallback — unmatched path stays empty.
	return ""
}

func normalizeSPAPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return path.Clean(p)
}

func (s *Service) lookupSPATitle(ctx context.Context, pageURL *url.URL, html []byte) string {
	if pageURL == nil {
		return ""
	}
	reqPath := normalizeSPAPath(pageURL.EscapedPath())
	origin := pageURL.Scheme + "://" + pageURL.Host
	ttl := s.frameTitleCacheTTL * time.Duration(spaRouteCacheTTLMul)

	if routes, ok := s.spaRouteCache.get(origin); ok {
		title := matchSPAPathTitle(routes, reqPath)
		if isPlausiblePageTitle(title) {
			return title
		}
	}

	routes := s.buildSPARouteTitles(ctx, pageURL, html, reqPath)
	merged := s.spaRouteCache.merge(origin, routes, ttl)
	title := matchSPAPathTitle(merged, reqPath)
	if !isPlausiblePageTitle(title) {
		return ""
	}
	return title
}

func (s *Service) buildSPARouteTitles(ctx context.Context, pageURL *url.URL, html []byte, focusPath string) map[string]string {
	out := make(map[string]string)
	scriptURLs := collectScriptURLs(pageURL, html)
	if len(scriptURLs) == 0 {
		return out
	}

	type scriptBlob struct {
		url  string
		body []byte
	}
	blobs := make([]scriptBlob, 0, len(scriptURLs))
	for i, u := range scriptURLs {
		if i >= spaMaxScripts {
			break
		}
		if err := ctx.Err(); err != nil {
			break
		}
		body, err := s.fetchBytes(ctx, u, spaScriptMaxBytes)
		if err != nil || len(body) == 0 {
			continue
		}
		blobs = append(blobs, scriptBlob{url: u, body: body})
	}
	if len(blobs) == 0 {
		return out
	}

	var combined strings.Builder
	chunkTitles := make(map[int]string) // webpack chunk id -> document.title
	for _, b := range blobs {
		combined.Write(b.body)
		combined.WriteByte('\n')
		if id, ok := chunkIDFromURL(b.url); ok {
			if title := firstDocTitle(b.body); title != "" {
				chunkTitles[id] = title
			}
		}
	}
	js := combined.String()

	// 1) meta/mata.title on routes
	for _, re := range []*regexp.Regexp{routePathTitleRe, routeTitlePathRe} {
		for _, m := range re.FindAllStringSubmatch(js, -1) {
			var p, title string
			if re == routePathTitleRe {
				p, title = m[1], m[2]
			} else {
				title, p = m[1], m[2]
			}
			p = normalizeSPAPath(p)
			title = normalizeTitle(title)
			if isPlausiblePageTitle(title) {
				out[p] = title
			}
		}
	}

	pathToComp := map[string]string{}
	for _, m := range routePathImportRe.FindAllStringSubmatch(js, -1) {
		pathToComp[normalizeSPAPath(m[1])] = strings.TrimSpace(m[2])
	}
	for _, m := range routePathNameRe.FindAllStringSubmatch(js, -1) {
		p := normalizeSPAPath(m[1])
		if _, ok := pathToComp[p]; !ok {
			pathToComp[p] = strings.TrimSpace(m[2])
		}
	}

	compToChunk := map[string]int{}
	for _, m := range webpackChunkRe.FindAllStringSubmatch(js, -1) {
		comp := strings.TrimSpace(m[1])
		id, ok := lastIntInList(m[2])
		if !ok {
			continue
		}
		base := comp
		if i := strings.IndexByte(comp, '/'); i >= 0 {
			base = comp[:i]
		}
		if _, ok := compToChunk[base]; !ok {
			compToChunk[base] = id
		}
		compToChunk[comp] = id
	}

	chunkHashes := map[int]string{}
	for _, m := range chunkHashMapRe.FindAllStringSubmatch(js, -1) {
		id, err := strconv.Atoi(m[1])
		if err != nil {
			continue
		}
		chunkHashes[id] = m[2]
	}

	pathToChunk := map[string]int{}
	for p, comp := range pathToComp {
		id, ok := compToChunk[comp]
		if !ok {
			if i := strings.LastIndexByte(comp, '/'); i >= 0 {
				id, ok = compToChunk[comp[i+1:]]
			}
		}
		if ok {
			pathToChunk[p] = id
		}
	}

	// Fill titles from already-downloaded numbered chunks.
	for p, id := range pathToChunk {
		if _, ok := out[p]; ok {
			continue
		}
		if title := chunkTitles[id]; isPlausiblePageTitle(title) {
			out[p] = title
		}
	}

	// Fetch lazy chunks still needed (prefer current path).
	needed := make([]int, 0, spaMaxExtraChunks)
	seenID := map[int]struct{}{}
	addNeed := func(id int) {
		if _, ok := chunkTitles[id]; ok {
			return
		}
		if _, ok := chunkHashes[id]; !ok {
			return
		}
		if _, ok := seenID[id]; ok {
			return
		}
		seenID[id] = struct{}{}
		needed = append(needed, id)
	}
	if focusPath != "" {
		if id, ok := pathToChunk[normalizeSPAPath(focusPath)]; ok {
			addNeed(id)
		}
	}
	for p, id := range pathToChunk {
		if len(needed) >= spaMaxExtraChunks {
			break
		}
		if _, ok := out[p]; ok {
			continue
		}
		addNeed(id)
	}

	baseDir := spaScriptBase(pageURL, scriptURLs)
	for _, id := range needed {
		if err := ctx.Err(); err != nil {
			break
		}
		hash := chunkHashes[id]
		u := strings.TrimSuffix(baseDir, "/") + "/" + strconv.Itoa(id) + "." + hash + ".js"
		body, err := s.fetchBytes(ctx, u, spaScriptMaxBytes)
		if err != nil || len(body) == 0 {
			continue
		}
		if title := firstDocTitle(body); title != "" {
			chunkTitles[id] = title
		}
	}

	for p, id := range pathToChunk {
		if _, ok := out[p]; ok {
			continue
		}
		if title := chunkTitles[id]; isPlausiblePageTitle(title) {
			out[p] = title
		}
	}

	return out
}

func firstDocTitle(body []byte) string {
	titles := docTitleRe.FindAllSubmatch(body, -1)
	if len(titles) == 0 {
		return ""
	}
	title := normalizeTitle(string(titles[0][1]))
	if !isPlausiblePageTitle(title) {
		return ""
	}
	return title
}

func lastIntInList(list string) (int, bool) {
	parts := strings.Split(list, ",")
	for i := len(parts) - 1; i >= 0; i-- {
		tok := strings.TrimSpace(parts[i])
		tok = strings.Trim(tok, `"'`)
		if n, err := strconv.Atoi(tok); err == nil {
			return n, true
		}
	}
	return 0, false
}

func spaScriptBase(pageURL *url.URL, scriptURLs []string) string {
	for _, u := range scriptURLs {
		parsed, err := url.Parse(u)
		if err != nil {
			continue
		}
		dir := path.Dir(parsed.EscapedPath())
		if strings.Contains(dir, "/static/js") || strings.HasSuffix(dir, "/js") {
			return parsed.Scheme + "://" + parsed.Host + dir
		}
	}
	return pageURL.Scheme + "://" + pageURL.Host + "/static/js"
}

func collectScriptURLs(pageURL *url.URL, html []byte) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, m := range scriptSrcRe.FindAllSubmatch(html, -1) {
		raw := strings.TrimSpace(string(m[1]))
		if raw == "" {
			raw = strings.TrimSpace(string(m[2]))
		}
		if raw == "" || strings.HasPrefix(raw, "data:") {
			continue
		}
		ref, err := url.Parse(raw)
		if err != nil {
			continue
		}
		abs := pageURL.ResolveReference(ref)
		if abs.Scheme != "http" && abs.Scheme != "https" {
			continue
		}
		if abs.Host != pageURL.Host {
			continue // only same-origin app bundles
		}
		u := abs.String()
		if _, ok := seen[u]; ok {
			continue
		}
		seen[u] = struct{}{}
		out = append(out, u)
	}
	// Prefer app/manifest chunks first for better route tables under timeout.
	prefer := func(u string) int {
		base := strings.ToLower(path.Base(u))
		switch {
		case strings.HasPrefix(base, "app."):
			return 0
		case strings.HasPrefix(base, "manifest."):
			return 1
		case chunkFileRe.MatchString(u):
			return 2
		case strings.HasPrefix(base, "vendor."):
			return 3
		default:
			return 4
		}
	}
	for i := 0; i < len(out); i++ {
		for j := i + 1; j < len(out); j++ {
			if prefer(out[j]) < prefer(out[i]) {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

func chunkIDFromURL(scriptURL string) (int, bool) {
	m := chunkFileRe.FindStringSubmatch(scriptURL)
	if len(m) != 2 {
		return 0, false
	}
	id, err := strconv.Atoi(m[1])
	if err != nil {
		return 0, false
	}
	return id, true
}

func (s *Service) fetchBytes(ctx context.Context, rawURL string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (iPhone; CPU iPhone OS 16_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.0 Mobile/15E148 Safari/604.1")
	req.Header.Set("Accept", "*/*")
	resp, err := s.titleHTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, limit))
}
