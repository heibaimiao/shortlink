package handler

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"shortlink/internal/redisclient"
	"shortlink/internal/robotblock"
	"shortlink/internal/security"
	"shortlink/internal/version"
)

type ServiceConfig struct {
	Redis              *redisclient.Client
	AdminDir           string
	APIPrefix          string
	RedirectMode       string
	FrameSecret        string
	FrameTitleTimeout  time.Duration
	FrameTitleCacheTTL time.Duration
	TitleHTTPClient    *http.Client
	Verifier           *security.Verifier
	Robots             *robotblock.Blocklist
}

type Service struct {
	redis              *redisclient.Client
	adminDir           string
	apiBasePath        string
	redirectMode       string
	frameSecret        string
	frameTitleTimeout  time.Duration
	frameTitleCacheTTL time.Duration
	titleHTTPClient    *http.Client
	titleCache         *titleCache
	spaRouteCache      *spaRouteCache
	verifier           *security.Verifier
	robots             *robotblock.Blocklist
}

func NewService(cfg ServiceConfig) *Service {
	var titleTimeout time.Duration
	switch {
	case cfg.FrameTitleTimeout < 0:
		titleTimeout = 0 // disabled
	case cfg.FrameTitleTimeout > 0:
		titleTimeout = cfg.FrameTitleTimeout
	default:
		if normalizeRedirectMode(cfg.RedirectMode) == "frame" {
			titleTimeout = defaultFrameTitleTimeout
		}
	}
	cacheTTL := cfg.FrameTitleCacheTTL
	if cacheTTL <= 0 {
		cacheTTL = defaultFrameTitleCacheTTL
	}
	client := cfg.TitleHTTPClient
	if client == nil {
		client = newTitleHTTPClient(titleTimeout)
	}
	return &Service{
		redis:              cfg.Redis,
		adminDir:           cfg.AdminDir,
		apiBasePath:        normalizeAPIBasePath(cfg.APIPrefix),
		redirectMode:       normalizeRedirectMode(cfg.RedirectMode),
		frameSecret:        cfg.FrameSecret,
		frameTitleTimeout:  titleTimeout,
		frameTitleCacheTTL: cacheTTL,
		titleHTTPClient:    client,
		titleCache:         newTitleCache(),
		spaRouteCache:      newSPARouteCache(),
		verifier:           cfg.Verifier,
		robots:             cfg.Robots,
	}
}

func (s *Service) Router() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", s.healthz)
	mux.HandleFunc(s.apiPath("/create"), s.withAuth(s.create))
	mux.HandleFunc(s.apiPath("/list"), s.withAuth(s.listShortlinks))
	mux.HandleFunc(s.apiPath("/query"), s.withAuth(s.query))
	mux.HandleFunc(s.apiPath("/delete"), s.withAuth(s.delete))
	mux.HandleFunc(s.apiPath("/domains/list"), s.withAuth(s.listDomains))
	mux.HandleFunc(s.apiPath("/domains/add"), s.withAuth(s.addDomain))
	mux.HandleFunc(s.apiPath("/domains/delete"), s.withAuth(s.deleteDomain))
	mux.HandleFunc(s.apiPath("/forwards/list"), s.withAuth(s.listForwards))
	mux.HandleFunc(s.apiPath("/forwards/add"), s.withAuth(s.addForward))
	mux.HandleFunc(s.apiPath("/forwards/delete"), s.withAuth(s.deleteForward))
	mux.HandleFunc(s.apiPath("/robots/list"), s.withAuth(s.listRobots))
	mux.HandleFunc(s.apiPath("/robots/add"), s.withAuth(s.addRobot))
	mux.HandleFunc(s.apiPath("/robots/delete"), s.withAuth(s.deleteRobot))
	mux.HandleFunc(s.apiPath("/stats/list"), s.withAuth(s.listStats))
	mux.HandleFunc(s.apiPath("/version"), s.withAuth(s.versionInfo))
	mux.HandleFunc("/_frame", s.frameTarget)
	mux.HandleFunc("/admin/", s.serveAdmin)
	mux.HandleFunc("/admin", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/admin/", http.StatusMovedPermanently)
	})
	mux.HandleFunc("/", s.redirectOrAdmin)
	return s.withAccessLog(s.withCORS(mux))
}

func (s *Service) healthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
}

func (s *Service) versionInfo(w http.ResponseWriter, _ *http.Request, _ []byte) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{
		"commit":   version.Commit,
		"built_at": version.BuiltAt,
	})
}

func (s *Service) withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, s.apiBasePath+"/") {
			origin := r.Header.Get("Origin")
			if origin == "" {
				origin = "*"
			}
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Methods", "POST, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "*")
			w.Header().Set("Vary", "Origin")
			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Service) withAccessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ww := &statusResponseWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(ww, r)
		log.Printf("%s %s %s %d %d %q", clientIP(r), r.Method, r.URL.RequestURI(), ww.status, ww.bytes, r.UserAgent())
	})
}

func clientIP(r *http.Request) string {
	for _, candidate := range forwardedIPs(r) {
		if ip := normalizeIP(candidate); ip != "" {
			return ip
		}
	}
	if ip := normalizeIP(r.RemoteAddr); ip != "" {
		return ip
	}
	return strings.TrimSpace(r.RemoteAddr)
}

func forwardedIPs(r *http.Request) []string {
	var ips []string
	if forwarded := strings.TrimSpace(r.Header.Get("Forwarded")); forwarded != "" {
		ips = append(ips, parseForwardedHeader(forwarded)...)
	}
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		for _, part := range strings.Split(xff, ",") {
			ips = append(ips, part)
		}
	}
	ips = append(ips,
		r.Header.Get("X-Real-IP"),
		r.Header.Get("CF-Connecting-IP"),
		r.Header.Get("True-Client-IP"),
	)
	return ips
}

func parseForwardedHeader(value string) []string {
	var ips []string
	for _, field := range strings.Split(value, ",") {
		for _, part := range strings.Split(field, ";") {
			part = strings.TrimSpace(part)
			if len(part) < 4 || !strings.EqualFold(part[:4], "for=") {
				continue
			}
			ips = append(ips, strings.TrimSpace(part[4:]))
		}
	}
	return ips
}

func normalizeIP(value string) string {
	value = strings.TrimSpace(strings.Trim(value, `"`))
	if value == "" || strings.EqualFold(value, "unknown") {
		return ""
	}
	if strings.HasPrefix(value, "[") && strings.Contains(value, "]") {
		if host, _, err := net.SplitHostPort(value); err == nil {
			value = host
		}
	}
	if host, _, err := net.SplitHostPort(value); err == nil {
		value = host
	}
	if strings.HasPrefix(value, "[") && strings.HasSuffix(value, "]") {
		value = strings.TrimPrefix(strings.TrimSuffix(value, "]"), "[")
	}
	if ip := net.ParseIP(value); ip != nil {
		return ip.String()
	}
	return ""
}

type statusResponseWriter struct {
	http.ResponseWriter
	status      int
	bytes       int
	wroteHeader bool
}

func (w *statusResponseWriter) WriteHeader(status int) {
	if w.wroteHeader {
		return
	}
	w.wroteHeader = true
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

func (w *statusResponseWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	n, err := w.ResponseWriter.Write(p)
	w.bytes += n
	return n, err
}

func (s *Service) withAuth(next func(http.ResponseWriter, *http.Request, []byte)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		body, err := io.ReadAll(r.Body)
		_ = r.Body.Close()
		if err != nil {
			http.Error(w, "read body: "+err.Error(), http.StatusBadRequest)
			return
		}
		if err := s.verifier.Verify(r.Context(), r, body); err != nil {
			http.NotFound(w, r)
			return
		}
		next(w, r, body)
	}
}

func (s *Service) apiPath(suffix string) string {
	return s.apiBasePath + suffix
}

func normalizeAPIBasePath(prefix string) string {
	prefix = strings.ToLower(strings.TrimSpace(strings.Trim(prefix, "/")))
	if prefix == "" {
		return "/api"
	}
	return "/" + prefix + "/api"
}

type createRequest struct {
	Domain string `json:"domain"`
	Code   string `json:"code"`
	URL    string `json:"url"`
}

type shortlinkRequest struct {
	Domain string `json:"domain"`
	Code   string `json:"code"`
}

type listShortlinksRequest struct {
	Domain string `json:"domain"`
}

type domainRequest struct {
	Domain      string `json:"domain"`
	DeleteLinks bool   `json:"delete_links"`
}

type forwardRequest struct {
	Domain string `json:"domain"`
	Target string `json:"target"`
}

type forwardInfo struct {
	Domain string `json:"domain"`
	Target string `json:"target"`
}

type shortlinkInfo struct {
	Domain   string `json:"domain"`
	Code     string `json:"code"`
	URL      string `json:"url"`
	ShortURL string `json:"short_url"`
}

type robotRequest struct {
	Pattern string `json:"pattern"`
}

func (s *Service) create(w http.ResponseWriter, r *http.Request, body []byte) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req createRequest
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	req.Domain = normalizeHost(req.Domain)
	req.Code = strings.TrimSpace(req.Code)
	req.URL = strings.TrimSpace(req.URL)
	if req.Domain == "" || req.URL == "" {
		http.Error(w, "missing required fields", http.StatusBadRequest)
		return
	}
	if err := s.requireDomain(r.Context(), req.Domain); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	if _, err := url.ParseRequestURI(req.URL); err != nil {
		http.Error(w, "invalid url", http.StatusBadRequest)
		return
	}
	if req.Code == "" {
		code, err := s.generateUniqueCode(r.Context(), req.Domain, 6)
		if err != nil {
			http.Error(w, "generate code: "+err.Error(), http.StatusBadGateway)
			return
		}
		req.Code = code
	} else {
		exists, err := s.shortlinkExists(r.Context(), req.Domain, req.Code)
		if err != nil {
			http.Error(w, "redis check: "+err.Error(), http.StatusBadGateway)
			return
		}
		if exists {
			http.Error(w, "code already exists", http.StatusConflict)
			return
		}
	}
	key := shortlinkKey(req.Domain, req.Code)
	if err := s.redis.Set(r.Context(), key, req.URL); err != nil {
		http.Error(w, "redis set: "+err.Error(), http.StatusBadGateway)
		return
	}

	resp := map[string]string{
		"code":      req.Code,
		"short_url": fmt.Sprintf("https://%s/%s", req.Domain, req.Code),
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *Service) listShortlinks(w http.ResponseWriter, r *http.Request, body []byte) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req listShortlinksRequest
	if len(body) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
	}
	req.Domain = normalizeHost(req.Domain)
	pattern := "sl:*"
	if req.Domain != "" {
		pattern = "sl:" + req.Domain + ":*"
	}
	keys, err := s.redis.Scan(r.Context(), pattern, 1000)
	if err != nil {
		http.Error(w, "redis scan: "+err.Error(), http.StatusBadGateway)
		return
	}
	sort.Strings(keys)

	links := make([]shortlinkInfo, 0, len(keys))
	for _, key := range keys {
		domain, code, ok := parseShortlinkKey(key)
		if !ok {
			continue
		}
		target, exists, err := s.redis.Get(r.Context(), key)
		if err != nil {
			http.Error(w, "redis get: "+err.Error(), http.StatusBadGateway)
			return
		}
		if !exists {
			continue
		}
		links = append(links, shortlinkInfo{
			Domain:   domain,
			Code:     code,
			URL:      target,
			ShortURL: fmt.Sprintf("https://%s/%s", domain, code),
		})
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string][]shortlinkInfo{"links": links})
}

func (s *Service) query(w http.ResponseWriter, r *http.Request, body []byte) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req shortlinkRequest
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	req.Domain = normalizeHost(req.Domain)
	req.Code = strings.TrimSpace(req.Code)
	if req.Domain == "" || req.Code == "" {
		http.Error(w, "missing required fields", http.StatusBadRequest)
		return
	}
	target, ok, err := s.redis.Get(r.Context(), shortlinkKey(req.Domain, req.Code))
	if err != nil {
		http.Error(w, "redis get: "+err.Error(), http.StatusBadGateway)
		return
	}
	if !ok {
		http.Error(w, "short link not found", http.StatusNotFound)
		return
	}
	resp := map[string]string{
		"domain":    req.Domain,
		"code":      req.Code,
		"url":       target,
		"short_url": fmt.Sprintf("https://%s/%s", req.Domain, req.Code),
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *Service) delete(w http.ResponseWriter, r *http.Request, body []byte) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req shortlinkRequest
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	req.Domain = normalizeHost(req.Domain)
	req.Code = strings.TrimSpace(req.Code)
	if req.Domain == "" || req.Code == "" {
		http.Error(w, "missing required fields", http.StatusBadRequest)
		return
	}
	deleted, err := s.redis.Del(r.Context(), shortlinkKey(req.Domain, req.Code))
	if err != nil {
		http.Error(w, "redis del: "+err.Error(), http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]bool{"deleted": deleted})
}

func (s *Service) listDomains(w http.ResponseWriter, r *http.Request, _ []byte) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	keys, err := s.redis.Scan(r.Context(), "domain:*", 1000)
	if err != nil {
		http.Error(w, "redis scan: "+err.Error(), http.StatusBadGateway)
		return
	}
	domains := make([]string, 0, len(keys))
	for _, key := range keys {
		domain, ok := parseDomainKey(key)
		if ok {
			domains = append(domains, domain)
		}
	}
	sort.Strings(domains)

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string][]string{"domains": domains})
}

func (s *Service) addDomain(w http.ResponseWriter, r *http.Request, body []byte) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req domainRequest
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	req.Domain = normalizeHost(req.Domain)
	if req.Domain == "" || strings.ContainsAny(req.Domain, "/ *") {
		http.Error(w, "invalid domain", http.StatusBadRequest)
		return
	}
	if err := s.redis.Set(r.Context(), domainKey(req.Domain), "1"); err != nil {
		http.Error(w, "redis set: "+err.Error(), http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"domain": req.Domain,
		"added":  true,
	})
}

func (s *Service) deleteDomain(w http.ResponseWriter, r *http.Request, body []byte) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req domainRequest
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	req.Domain = normalizeHost(req.Domain)
	if req.Domain == "" {
		http.Error(w, "missing domain", http.StatusBadRequest)
		return
	}
	deleted, err := s.redis.Del(r.Context(), domainKey(req.Domain))
	if err != nil {
		http.Error(w, "redis del: "+err.Error(), http.StatusBadGateway)
		return
	}
	deletedLinks := 0
	if req.DeleteLinks {
		keys, err := s.redis.Scan(r.Context(), "sl:"+req.Domain+":*", 1000)
		if err != nil {
			http.Error(w, "redis scan: "+err.Error(), http.StatusBadGateway)
			return
		}
		for _, key := range keys {
			ok, err := s.redis.Del(r.Context(), key)
			if err != nil {
				http.Error(w, "redis del: "+err.Error(), http.StatusBadGateway)
				return
			}
			if ok {
				deletedLinks++
			}
		}
	}
	writeDomainResponse(w, req.Domain, deleted, deletedLinks)
}

func (s *Service) listForwards(w http.ResponseWriter, r *http.Request, _ []byte) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	keys, err := s.redis.Scan(r.Context(), "forward:*", 1000)
	if err != nil {
		http.Error(w, "redis scan: "+err.Error(), http.StatusBadGateway)
		return
	}
	forwards := make([]forwardInfo, 0, len(keys))
	for _, key := range keys {
		domain, ok := parseForwardKey(key)
		if !ok {
			continue
		}
		target, exists, err := s.redis.Get(r.Context(), key)
		if err != nil {
			http.Error(w, "redis get: "+err.Error(), http.StatusBadGateway)
			return
		}
		if !exists {
			continue
		}
		forwards = append(forwards, forwardInfo{Domain: domain, Target: target})
	}
	sort.Slice(forwards, func(i, j int) bool {
		if forwards[i].Domain == forwards[j].Domain {
			return forwards[i].Target < forwards[j].Target
		}
		return forwards[i].Domain < forwards[j].Domain
	})

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string][]forwardInfo{"forwards": forwards})
}

func (s *Service) addForward(w http.ResponseWriter, r *http.Request, body []byte) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req forwardRequest
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	req.Domain = normalizeHost(req.Domain)
	if req.Domain == "" || strings.ContainsAny(req.Domain, "/ *") {
		http.Error(w, "invalid domain", http.StatusBadRequest)
		return
	}
	if err := s.requireDomain(r.Context(), req.Domain); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	target, err := normalizeForwardTarget(req.Target)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.redis.Set(r.Context(), forwardKey(req.Domain), target); err != nil {
		http.Error(w, "redis set: "+err.Error(), http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"domain": req.Domain,
		"target": target,
		"added":  true,
	})
}

func (s *Service) deleteForward(w http.ResponseWriter, r *http.Request, body []byte) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req forwardRequest
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	req.Domain = normalizeHost(req.Domain)
	if req.Domain == "" {
		http.Error(w, "missing domain", http.StatusBadRequest)
		return
	}
	deleted, err := s.redis.Del(r.Context(), forwardKey(req.Domain))
	if err != nil {
		http.Error(w, "redis del: "+err.Error(), http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"domain":  req.Domain,
		"deleted": deleted,
	})
}

func (s *Service) listRobots(w http.ResponseWriter, r *http.Request, _ []byte) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string][]string{"patterns": s.robots.List()})
}

func (s *Service) addRobot(w http.ResponseWriter, r *http.Request, body []byte) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req robotRequest
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if err := s.robots.Add(r.Context(), req.Pattern); err != nil {
		http.Error(w, "add robot pattern: "+err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string][]string{"patterns": s.robots.List()})
}

func (s *Service) deleteRobot(w http.ResponseWriter, r *http.Request, body []byte) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req robotRequest
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	deleted, err := s.robots.Delete(r.Context(), req.Pattern)
	if err != nil {
		http.Error(w, "delete robot pattern: "+err.Error(), http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]bool{"deleted": deleted})
}

func (s *Service) serveAdmin(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/admin/")
	if name == "" || name == "." {
		name = "index.html"
	}
	name = filepath.Clean(name)
	if strings.HasPrefix(name, "..") {
		http.NotFound(w, r)
		return
	}
	full := filepath.Join(s.adminDir, name)
	if _, err := os.Stat(full); err != nil {
		http.NotFound(w, r)
		return
	}
	http.ServeFile(w, r, full)
}

func (s *Service) redirectOrAdmin(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, s.apiBasePath+"/") || strings.HasPrefix(r.URL.Path, "/admin") {
		http.NotFound(w, r)
		return
	}
	if s.robots.Match(r.UserAgent()) {
		http.Error(w, "blocked user agent", http.StatusForbidden)
		return
	}
	ctx := r.Context()
	host := normalizeHost(r.Host)
	code := redirectCodeFromPath(r.URL.Path)
	if code == "" {
		if target, ok, err := s.lookupForwardTarget(ctx, host, r.URL); err != nil {
			http.Error(w, "redis get: "+err.Error(), http.StatusBadGateway)
			return
		} else if ok {
			s.writeRedirect(w, r, target)
			return
		}
		http.NotFound(w, r)
		return
	}
	if err := s.requireDomain(ctx, host); err != nil {
		http.NotFound(w, r)
		return
	}
	target, ok, err := s.redis.Get(ctx, shortlinkKey(host, code))
	if err != nil {
		http.Error(w, "redis get: "+err.Error(), http.StatusBadGateway)
		return
	}
	if ok {
		target = mergeRedirectTarget(target, r.URL.Query())
		s.recordShortlinkHit(ctx, host, code)
		s.writeRedirect(w, r, target)
		return
	}
	if target, ok, err := s.lookupForwardTarget(ctx, host, r.URL); err != nil {
		http.Error(w, "redis get: "+err.Error(), http.StatusBadGateway)
		return
	} else if ok {
		s.writeRedirect(w, r, target)
		return
	}
	http.NotFound(w, r)
}

func redirectCodeFromPath(path string) string {
	trimmed := strings.Trim(path, "/")
	if trimmed == "" {
		return ""
	}
	parts := strings.Split(trimmed, "/")
	return parts[0]
}

func (s *Service) writeRedirect(w http.ResponseWriter, r *http.Request, target string) {
	switch s.redirectMode {
	case "frame":
		s.writeFrameRedirect(w, r, target)
	case "implicit":
		writeImplicitRedirect(w, target)
	default:
		http.Redirect(w, r, target, http.StatusFound)
	}
}

func mergeRedirectTarget(target string, incoming url.Values) string {
	if len(incoming) == 0 {
		return target
	}

	parsed, err := url.Parse(target)
	if err != nil {
		return target
	}

	targetQuery := parsed.Query()
	changed := false
	for key, values := range incoming {
		if _, exists := targetQuery[key]; exists {
			continue
		}
		for _, value := range values {
			targetQuery.Add(key, value)
			changed = true
		}
	}

	if !changed {
		return target
	}

	parsed.RawQuery = targetQuery.Encode()
	return parsed.String()
}

func writeImplicitRedirect(w http.ResponseWriter, target string) {
	targetJS, err := json.Marshal(target)
	if err != nil {
		http.Error(w, "encode redirect target: "+err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintf(w, `<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <meta name="referrer" content="no-referrer">
  <meta http-equiv="refresh" content="0;url=%s">
  <title>Redirecting</title>
</head>
<body>
  <script>location.replace(%s);</script>
</body>
</html>`, html.EscapeString(target), targetJS)
}

func (s *Service) writeFrameRedirect(w http.ResponseWriter, r *http.Request, target string) {
	token, err := sealFrameTarget(target, s.frameSecret)
	if err != nil {
		http.Error(w, "encode frame target: "+err.Error(), http.StatusInternalServerError)
		return
	}
	frameURL := "/_frame?to=" + url.QueryEscape(token)
	pageTitle := s.framePageTitle(target)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintf(w, `<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <meta name="referrer" content="no-referrer">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>%s</title>
  <style>
    html, body, iframe { width: 100%%; height: 100%%; margin: 0; border: 0; }
    body { overflow: hidden; background: #fff; }
  </style>
</head>
<body>
  <iframe src="%s" referrerpolicy="no-referrer" allowfullscreen></iframe>
</body>
</html>`, html.EscapeString(pageTitle), html.EscapeString(frameURL))
}

func (s *Service) frameTarget(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	token := r.URL.Query().Get("to")
	if token == "" {
		http.NotFound(w, r)
		return
	}
	target, err := openFrameTarget(token, s.frameSecret)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	http.Redirect(w, r, target, http.StatusFound)
}

func sealFrameTarget(target, secret string) (string, error) {
	if strings.TrimSpace(secret) == "" {
		return "", fmt.Errorf("missing frame secret")
	}
	aead, err := frameAEAD(secret)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := aead.Seal(nonce, nonce, []byte(target), nil)
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

func openFrameTarget(token, secret string) (string, error) {
	aead, err := frameAEAD(secret)
	if err != nil {
		return "", err
	}
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return "", err
	}
	if len(raw) < aead.NonceSize() {
		return "", fmt.Errorf("invalid token")
	}
	nonce := raw[:aead.NonceSize()]
	ciphertext := raw[aead.NonceSize():]
	plain, err := aead.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", err
	}
	target := string(plain)
	if _, err := url.ParseRequestURI(target); err != nil {
		return "", err
	}
	return target, nil
}

func frameAEAD(secret string) (cipher.AEAD, error) {
	key := sha256.Sum256([]byte("shortlink-frame:" + secret))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func normalizeRedirectMode(mode string) string {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "implicit" || mode == "frame" {
		return mode
	}
	return "302"
}

func shortlinkKey(domain, code string) string {
	return "sl:" + normalizeHost(domain) + ":" + code
}

func forwardKey(domain string) string {
	return "forward:" + normalizeHost(domain)
}

func parseForwardKey(key string) (string, bool) {
	domain, ok := strings.CutPrefix(key, "forward:")
	if !ok || domain == "" {
		return "", false
	}
	return domain, true
}

func normalizeForwardTarget(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("missing target")
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("invalid target url")
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", fmt.Errorf("target must use http or https")
	}
	host := normalizeHost(parsed.Host)
	if host == "" {
		return "", fmt.Errorf("invalid target host")
	}
	if path := strings.TrimSuffix(parsed.EscapedPath(), "/"); path != "" {
		return "", fmt.Errorf("target must not include a path")
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", fmt.Errorf("target must not include query or fragment")
	}
	target := parsed.Scheme + "://" + host
	if port := parsed.Port(); port != "" {
		target += ":" + port
	}
	return target, nil
}

func buildForwardTarget(forwardBase string, reqURL *url.URL) (string, error) {
	if _, err := url.Parse(forwardBase); err != nil {
		return "", err
	}
	path := reqURL.EscapedPath()
	if path == "" {
		path = "/"
	}
	target := forwardBase + path
	if reqURL.RawQuery != "" {
		target += "?" + reqURL.RawQuery
	}
	if _, err := url.ParseRequestURI(target); err != nil {
		return "", err
	}
	return target, nil
}

func (s *Service) lookupForwardTarget(ctx context.Context, host string, reqURL *url.URL) (string, bool, error) {
	if err := s.requireDomain(ctx, host); err != nil {
		return "", false, nil
	}
	forwardBase, ok, err := s.redis.Get(ctx, forwardKey(host))
	if err != nil {
		return "", false, err
	}
	if !ok {
		return "", false, nil
	}
	target, err := buildForwardTarget(forwardBase, reqURL)
	if err != nil {
		return "", false, err
	}
	return target, true, nil
}

func domainKey(domain string) string {
	return "domain:" + normalizeHost(domain)
}

func parseShortlinkKey(key string) (string, string, bool) {
	parts := strings.SplitN(key, ":", 3)
	if len(parts) != 3 || parts[0] != "sl" || parts[1] == "" || parts[2] == "" {
		return "", "", false
	}
	return parts[1], parts[2], true
}

func parseDomainKey(key string) (string, bool) {
	domain, ok := strings.CutPrefix(key, "domain:")
	if !ok || domain == "" {
		return "", false
	}
	return domain, true
}

func normalizeHost(host string) string {
	host = strings.TrimSpace(host)
	host = strings.ToLower(host)
	if host == "" {
		return ""
	}
	if strings.Contains(host, "://") {
		if parsed, err := url.Parse(host); err == nil {
			host = parsed.Host
		}
	}
	if before, _, ok := strings.Cut(host, "/"); ok {
		host = before
	}
	if i := strings.IndexByte(host, ':'); i >= 0 {
		host = host[:i]
	}
	return host
}

func (s *Service) requireDomain(ctx context.Context, domain string) error {
	if domain == "" {
		return fmt.Errorf("missing domain")
	}
	_, ok, err := s.redis.Get(ctx, domainKey(domain))
	if err != nil {
		return fmt.Errorf("redis get domain: %w", err)
	}
	if !ok {
		return fmt.Errorf("domain is not allowed")
	}
	return nil
}

func writeDomainResponse(w http.ResponseWriter, domain string, deleted bool, deletedLinks int) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"domain":        domain,
		"deleted":       deleted,
		"deleted_links": deletedLinks,
	})
}

func (s *Service) shortlinkExists(ctx context.Context, domain, code string) (bool, error) {
	_, ok, err := s.redis.Get(ctx, shortlinkKey(domain, code))
	return ok, err
}

func (s *Service) generateUniqueCode(ctx context.Context, domain string, length int) (string, error) {
	for i := 0; i < 32; i++ {
		code, err := randomCode(length)
		if err != nil {
			return "", err
		}
		exists, err := s.shortlinkExists(ctx, domain, code)
		if err != nil {
			return "", err
		}
		if !exists {
			return code, nil
		}
	}
	return "", fmt.Errorf("unable to find available code")
}

func randomCode(length int) (string, error) {
	const alphabet = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	if length <= 0 {
		return "", fmt.Errorf("invalid code length")
	}
	b := make([]byte, length)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return string(b), nil
}
