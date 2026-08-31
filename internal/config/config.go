package config

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	Server   ServerConfig
	Redis    RedisConfig
	Security SecurityConfig
	Robots   RobotsConfig
	Logging  LoggingConfig
}

type ServerConfig struct {
	Addr               string
	AdminDir           string
	APIPrefix          string
	RedirectMode       string
	FrameTitleTimeout  time.Duration
	FrameTitleCacheTTL time.Duration
	ReadTimeout        time.Duration
	WriteTimeout       time.Duration
	IdleTimeout        time.Duration
}

type RedisConfig struct {
	Addr     string
	Password string
	DB       int
}

type SecurityConfig struct {
	APIKey        string
	APISecret     string
	TimestampSkew time.Duration
	NonceTTL      time.Duration
}

type RobotsConfig struct {
	BlacklistPath string
	RedisKey      string
}

type LoggingConfig struct {
	Dir  string
	File string
}

func Load(path string) (Config, error) {
	cfg := defaults()
	if err := applyYAML(path, &cfg); err != nil {
		return Config{}, err
	}
	applyEnv(&cfg)
	return cfg, nil
}

func defaults() Config {
	return Config{
		Server: ServerConfig{
			Addr:               ":8080",
			AdminDir:           "web/admin",
			APIPrefix:          "v04gisi0",
			RedirectMode:       "frame",
			FrameTitleTimeout:  2 * time.Second,
			FrameTitleCacheTTL: time.Hour,
			ReadTimeout:        5 * time.Second,
			WriteTimeout:       10 * time.Second,
			IdleTimeout:        60 * time.Second,
		},
		Redis: RedisConfig{
			Addr: "127.0.0.1:6379",
			DB:   0,
		},
		Security: SecurityConfig{
			APIKey:        "",
			APISecret:     "",
			TimestampSkew: 60 * time.Second,
			NonceTTL:      5 * time.Minute,
		},
		Robots: RobotsConfig{
			BlacklistPath: "configs/COUNTER_Robots_list.txt",
			RedisKey:      "robots:blacklist",
		},
		Logging: LoggingConfig{
			Dir:  "logs",
			File: "shortlink.log",
		},
	}
}

func applyEnv(cfg *Config) {
	if v := os.Getenv("SHORTLINK_SERVER_ADDR"); v != "" {
		cfg.Server.Addr = v
	}
	if v := os.Getenv("SHORTLINK_ADMIN_DIR"); v != "" {
		cfg.Server.AdminDir = v
	}
	if v := os.Getenv("SHORTLINK_API_PREFIX"); v != "" {
		cfg.Server.APIPrefix = v
	}
	if v := os.Getenv("SHORTLINK_REDIRECT_MODE"); v != "" {
		cfg.Server.RedirectMode = normalizeRedirectMode(v)
	}
	if v := os.Getenv("SHORTLINK_FRAME_TITLE_TIMEOUT_SECONDS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			if n < 0 {
				cfg.Server.FrameTitleTimeout = -1
			} else {
				cfg.Server.FrameTitleTimeout = time.Duration(n) * time.Second
			}
		}
	}
	if v := os.Getenv("SHORTLINK_FRAME_TITLE_CACHE_TTL_SECONDS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			cfg.Server.FrameTitleCacheTTL = time.Duration(n) * time.Second
		}
	}
	if v := os.Getenv("REDIS_ADDR"); v != "" {
		cfg.Redis.Addr = v
	}
	if v := os.Getenv("REDIS_PASSWORD"); v != "" {
		cfg.Redis.Password = v
	}
	if v := os.Getenv("REDIS_DB"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.Redis.DB = n
		}
	}
	if v := os.Getenv("SHORTLINK_API_KEY"); v != "" {
		cfg.Security.APIKey = v
	}
	if v := os.Getenv("SHORTLINK_API_SECRET"); v != "" {
		cfg.Security.APISecret = v
	}
	if v := os.Getenv("SHORTLINK_TIMESTAMP_SKEW_SECONDS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.Security.TimestampSkew = time.Duration(n) * time.Second
		}
	}
	if v := os.Getenv("SHORTLINK_NONCE_TTL_SECONDS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.Security.NonceTTL = time.Duration(n) * time.Second
		}
	}
	if v := os.Getenv("SHORTLINK_ROBOTS_BLACKLIST"); v != "" {
		cfg.Robots.BlacklistPath = v
	}
	if v := os.Getenv("SHORTLINK_ROBOTS_REDIS_KEY"); v != "" {
		cfg.Robots.RedisKey = v
	}
	if v := os.Getenv("SHORTLINK_LOG_DIR"); v != "" {
		cfg.Logging.Dir = v
	}
	if v := os.Getenv("SHORTLINK_LOG_FILE"); v != "" {
		cfg.Logging.File = v
	}
}

func applyYAML(path string, cfg *Config) error {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	defer f.Close()

	type section string
	var cur section
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasSuffix(line, ":") && !strings.Contains(line, " ") {
			cur = section(strings.TrimSuffix(line, ":"))
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.TrimSpace(parts[0])
		val := strings.TrimSpace(parts[1])
		val = strings.Trim(val, `"'`)
		switch cur {
		case "server":
			switch key {
			case "addr":
				cfg.Server.Addr = val
			case "admin_dir":
				cfg.Server.AdminDir = val
			case "api_prefix":
				cfg.Server.APIPrefix = val
			case "redirect_mode":
				cfg.Server.RedirectMode = normalizeRedirectMode(val)
			case "frame_title_timeout_seconds":
				if n, err := strconv.Atoi(val); err == nil {
					if n < 0 {
						cfg.Server.FrameTitleTimeout = -1
					} else {
						cfg.Server.FrameTitleTimeout = time.Duration(n) * time.Second
					}
				}
			case "frame_title_cache_ttl_seconds":
				if n, err := strconv.Atoi(val); err == nil && n > 0 {
					cfg.Server.FrameTitleCacheTTL = time.Duration(n) * time.Second
				}
			}
		case "redis":
			switch key {
			case "addr":
				cfg.Redis.Addr = val
			case "password":
				cfg.Redis.Password = val
			case "db":
				if n, err := strconv.Atoi(val); err == nil {
					cfg.Redis.DB = n
				}
			}
		case "security":
			switch key {
			case "api_key":
				cfg.Security.APIKey = val
			case "api_secret":
				cfg.Security.APISecret = val
			case "timestamp_skew_seconds":
				if n, err := strconv.Atoi(val); err == nil {
					cfg.Security.TimestampSkew = time.Duration(n) * time.Second
				}
			case "nonce_ttl_seconds":
				if n, err := strconv.Atoi(val); err == nil {
					cfg.Security.NonceTTL = time.Duration(n) * time.Second
				}
			}
		case "robots":
			switch key {
			case "blacklist_path":
				cfg.Robots.BlacklistPath = val
			case "redis_key":
				cfg.Robots.RedisKey = val
			}
		case "logging":
			switch key {
			case "dir":
				cfg.Logging.Dir = val
			case "file":
				cfg.Logging.File = val
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("scan config: %w", err)
	}
	return nil
}

func normalizeRedirectMode(mode string) string {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "implicit" || mode == "frame" {
		return mode
	}
	return "302"
}
