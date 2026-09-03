package handler

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

type statsListRequest struct {
	Domain string `json:"domain"`
}

type shortlinkStat struct {
	Domain string `json:"domain"`
	Code   string `json:"code"`
	Total  int64  `json:"total"`
	Today  int64  `json:"today"`
}

func statsDay() string {
	return time.Now().Format("2006-01-02")
}

func shortlinkPVTotalKey(domain, code string) string {
	return "pv:sl:" + normalizeHost(domain) + ":" + code
}

func shortlinkPVDayKey(domain, code, day string) string {
	return "pv:sl:" + normalizeHost(domain) + ":" + code + ":" + day
}

func (s *Service) recordShortlinkHit(ctx context.Context, domain, code string) {
	day := statsDay()
	if _, err := s.redis.Incr(ctx, shortlinkPVTotalKey(domain, code)); err != nil {
		log.Printf("stats incr shortlink total: %v", err)
	}
	if _, err := s.redis.Incr(ctx, shortlinkPVDayKey(domain, code, day)); err != nil {
		log.Printf("stats incr shortlink day: %v", err)
	}
}

func (s *Service) listStats(w http.ResponseWriter, r *http.Request, body []byte) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req statsListRequest
	if len(body) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
	}
	req.Domain = normalizeHost(req.Domain)
	day := statsDay()
	ctx := r.Context()

	shortlinks, err := s.collectShortlinkStats(ctx, req.Domain, day)
	if err != nil {
		http.Error(w, "stats list: "+err.Error(), http.StatusBadGateway)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"day":        day,
		"shortlinks": shortlinks,
	})
}

func (s *Service) collectShortlinkStats(ctx context.Context, domainFilter, day string) ([]shortlinkStat, error) {
	pattern := "sl:*"
	if domainFilter != "" {
		pattern = "sl:" + domainFilter + ":*"
	}
	keys, err := s.redis.Scan(ctx, pattern, 200)
	if err != nil {
		return nil, err
	}

	type pair struct{ domain, code string }
	seen := make(map[string]pair)
	for _, key := range keys {
		domain, code, ok := parseShortlinkKey(key)
		if !ok {
			continue
		}
		if domainFilter != "" && !strings.EqualFold(domain, domainFilter) {
			continue
		}
		seen[domain+"\x00"+code] = pair{domain: domain, code: code}
	}

	out := make([]shortlinkStat, 0, len(seen))
	for _, p := range seen {
		total, err := redisInt(ctx, s.redis, shortlinkPVTotalKey(p.domain, p.code))
		if err != nil {
			return nil, err
		}
		today, err := redisInt(ctx, s.redis, shortlinkPVDayKey(p.domain, p.code, day))
		if err != nil {
			return nil, err
		}
		out = append(out, shortlinkStat{
			Domain: p.domain,
			Code:   p.code,
			Total:  total,
			Today:  today,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Today != out[j].Today {
			return out[i].Today > out[j].Today
		}
		if out[i].Total != out[j].Total {
			return out[i].Total > out[j].Total
		}
		if out[i].Domain != out[j].Domain {
			return out[i].Domain < out[j].Domain
		}
		return out[i].Code < out[j].Code
	})
	return out, nil
}

func redisInt(ctx context.Context, redis interface {
	Get(context.Context, string) (string, bool, error)
}, key string) (int64, error) {
	val, ok, err := redis.Get(ctx, key)
	if err != nil {
		return 0, err
	}
	if !ok || val == "" {
		return 0, nil
	}
	n, err := strconv.ParseInt(val, 10, 64)
	if err != nil {
		return 0, nil
	}
	return n, nil
}
