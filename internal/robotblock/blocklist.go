package robotblock

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"sync"

	"shortlink/internal/redisclient"
)

const defaultRedisKey = "robots:blacklist"

type Blocklist struct {
	mu       sync.RWMutex
	rules    []string
	patterns []*regexp.Regexp
	redis    *redisclient.Client
	redisKey string
}

func Load(path string) (*Blocklist, error) {
	rules, patterns, err := loadRulesFromFile(path)
	if err != nil {
		return nil, err
	}
	return &Blocklist{rules: rules, patterns: patterns}, nil
}

func LoadWithRedis(ctx context.Context, path string, redis *redisclient.Client, redisKey string) (*Blocklist, error) {
	if redisKey == "" {
		redisKey = defaultRedisKey
	}
	fileRules, filePatterns, err := loadRulesFromFile(path)
	if err != nil {
		return nil, err
	}
	b := &Blocklist{
		rules:    fileRules,
		patterns: filePatterns,
		redis:    redis,
		redisKey: redisKey,
	}
	if redis == nil {
		return b, nil
	}
	data, ok, err := redis.Get(ctx, redisKey)
	if err != nil {
		return nil, err
	}
	if ok {
		if err := b.loadJSON(data); err != nil {
			return nil, fmt.Errorf("load redis robot blacklist: %w", err)
		}
		return b, nil
	}
	if err := b.persist(ctx); err != nil {
		return nil, err
	}
	return b, nil
}

func loadRulesFromFile(path string) ([]string, []*regexp.Regexp, error) {
	if path == "" {
		return nil, nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()

	var rules []string
	var patterns []*regexp.Regexp
	scanner := bufio.NewScanner(f)
	for lineNo := 1; scanner.Scan(); lineNo++ {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		re, err := regexp.Compile("(?i)" + line)
		if err != nil {
			return nil, nil, fmt.Errorf("%s:%d: %w", path, lineNo, err)
		}
		rules = append(rules, line)
		patterns = append(patterns, re)
	}
	if err := scanner.Err(); err != nil {
		return nil, nil, err
	}
	return rules, patterns, nil
}

func (b *Blocklist) Match(userAgent string) bool {
	if b == nil {
		return false
	}
	userAgent = strings.TrimSpace(userAgent)
	if userAgent == "" {
		userAgent = "no_user_agent"
	}
	if isLikelyHumanBrowser(userAgent) {
		return false
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	for _, pattern := range b.patterns {
		if pattern.MatchString(userAgent) {
			return true
		}
	}
	return false
}

func (b *Blocklist) Len() int {
	if b == nil {
		return 0
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	return len(b.patterns)
}

func (b *Blocklist) List() []string {
	if b == nil {
		return nil
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	rules := make([]string, len(b.rules))
	copy(rules, b.rules)
	return rules
}

func (b *Blocklist) Add(ctx context.Context, rule string) error {
	if b == nil {
		return nil
	}
	rule = strings.TrimSpace(rule)
	if rule == "" {
		return fmt.Errorf("missing robot pattern")
	}
	compiled, err := regexp.Compile("(?i)" + rule)
	if err != nil {
		return err
	}
	b.mu.Lock()
	for _, existing := range b.rules {
		if strings.EqualFold(existing, rule) {
			b.mu.Unlock()
			return nil
		}
	}
	b.rules = append(b.rules, rule)
	b.patterns = append(b.patterns, compiled)
	b.mu.Unlock()
	if err := b.persist(ctx); err != nil {
		return err
	}
	return nil
}

func (b *Blocklist) Delete(ctx context.Context, rule string) (bool, error) {
	if b == nil {
		return false, nil
	}
	rule = strings.TrimSpace(rule)
	b.mu.Lock()
	nextRules := b.rules[:0]
	deleted := false
	for _, existing := range b.rules {
		if strings.EqualFold(existing, rule) {
			deleted = true
			continue
		}
		nextRules = append(nextRules, existing)
	}
	if !deleted {
		b.mu.Unlock()
		return false, nil
	}
	nextPatterns, err := compileRules(nextRules)
	if err != nil {
		b.mu.Unlock()
		return false, err
	}
	b.rules = nextRules
	b.patterns = nextPatterns
	b.mu.Unlock()
	if err := b.persist(ctx); err != nil {
		return false, err
	}
	return true, nil
}

func (b *Blocklist) loadJSON(data string) error {
	var rules []string
	if err := json.Unmarshal([]byte(data), &rules); err != nil {
		return err
	}
	patterns, err := compileRules(rules)
	if err != nil {
		return err
	}
	b.mu.Lock()
	b.rules = normalizedRules(rules)
	b.patterns = patterns
	b.mu.Unlock()
	return nil
}

func (b *Blocklist) persist(ctx context.Context) error {
	if b == nil || b.redis == nil {
		return nil
	}
	b.mu.RLock()
	data, err := json.Marshal(b.rules)
	b.mu.RUnlock()
	if err != nil {
		return err
	}
	return b.redis.Set(ctx, b.redisKey, string(data))
}

func compileRules(rules []string) ([]*regexp.Regexp, error) {
	var patterns []*regexp.Regexp
	for _, rule := range normalizedRules(rules) {
		re, err := regexp.Compile("(?i)" + rule)
		if err != nil {
			return nil, err
		}
		patterns = append(patterns, re)
	}
	return patterns, nil
}

func normalizedRules(rules []string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, rule := range rules {
		rule = strings.TrimSpace(rule)
		if rule == "" || strings.HasPrefix(rule, "#") {
			continue
		}
		key := strings.ToLower(rule)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, rule)
	}
	return out
}

func isLikelyHumanBrowser(userAgent string) bool {
	ua := strings.ToLower(userAgent)
	if !strings.Contains(ua, "mozilla/") {
		return false
	}
	for _, token := range []string{
		"bot", "spider", "crawl", "slurp", "headless", "preview",
		"fetcher", "validator", "monitor", "scanner",
	} {
		if strings.Contains(ua, token) {
			return false
		}
	}
	for _, token := range []string{
		"chrome/", "crios/", "firefox/", "fxios/", "safari/", "edg/",
		"opr/", "opera/", "samsungbrowser/", "ucbrowser/", "mqqbrowser/",
		"micromessenger/", "huaweibrowser/", "miuibrowser/", "quark/",
		"baidubrowser/", "baiduboxapp/",
	} {
		if strings.Contains(ua, token) {
			return true
		}
	}
	return false
}
