package main

import (
	"context"
	"crypto/rand"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"shortlink/internal/config"
	"shortlink/internal/handler"
	"shortlink/internal/logger"
	"shortlink/internal/redisclient"
	"shortlink/internal/robotblock"
	"shortlink/internal/security"
)

func main() {
	cfgPath := os.Getenv("SHORTLINK_CONFIG")
	if cfgPath == "" {
		cfgPath = filepath.Join("configs", "config.yaml")
	}

	cfg, err := config.Load(cfgPath)
	if err != nil {
		log.Fatalf("load config: %v", err)
	}
	logFile, err := logger.Setup(logger.Config{
		Dir:  cfg.Logging.Dir,
		File: cfg.Logging.File,
	})
	if err != nil {
		log.Fatalf("setup logging: %v", err)
	}
	defer logFile.Close()

	redisClient := redisclient.New(redisclient.Options{
		Addr:     cfg.Redis.Addr,
		Password: cfg.Redis.Password,
		DB:       cfg.Redis.DB,
	})
	if err := redisClient.Ping(context.Background()); err != nil {
		log.Fatalf("connect redis %s: %v", cfg.Redis.Addr, err)
	}
	log.Printf("connected redis %s db %d", cfg.Redis.Addr, cfg.Redis.DB)

	verifier := security.NewVerifier(security.VerifierConfig{
		APIKey:        cfg.Security.APIKey,
		APISecret:     cfg.Security.APISecret,
		TimestampSkew: cfg.Security.TimestampSkew,
		NonceTTL:      cfg.Security.NonceTTL,
		Redis:         redisClient,
	})

	robots, err := robotblock.LoadWithRedis(context.Background(), cfg.Robots.BlacklistPath, redisClient, cfg.Robots.RedisKey)
	if err != nil {
		log.Fatalf("load robots blacklist: %v", err)
	}
	log.Printf("loaded %d robot blacklist patterns", robots.Len())

	apiPrefix, err := apiPrefixOrRandom(cfg.Server.APIPrefix)
	if err != nil {
		log.Fatalf("generate api prefix: %v", err)
	}

	svc := handler.NewService(handler.ServiceConfig{
		Redis:              redisClient,
		AdminDir:           cfg.Server.AdminDir,
		APIPrefix:          apiPrefix,
		RedirectMode:       cfg.Server.RedirectMode,
		FrameSecret:        cfg.Security.APISecret,
		FrameTitleTimeout:  cfg.Server.FrameTitleTimeout,
		FrameTitleCacheTTL: cfg.Server.FrameTitleCacheTTL,
		Verifier:           verifier,
		Robots:             robots,
	})

	server := &http.Server{
		Addr:         cfg.Server.Addr,
		Handler:      svc.Router(),
		ReadTimeout:  cfg.Server.ReadTimeout,
		WriteTimeout: cfg.Server.WriteTimeout,
		IdleTimeout:  cfg.Server.IdleTimeout,
	}

	log.Printf("shortlink gateway listening on %s", cfg.Server.Addr)
	log.Printf("management api base path: /%s/api", apiPrefix)
	log.Fatal(server.ListenAndServe())
}

func apiPrefixOrRandom(value string) (string, error) {
	value = strings.ToLower(strings.TrimSpace(strings.Trim(value, "/")))
	if value != "" {
		return value, nil
	}

	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	buf := make([]byte, 5)
	randBytes := make([]byte, len(buf))
	if _, err := rand.Read(randBytes); err != nil {
		return "", fmt.Errorf("read random: %w", err)
	}
	for i, b := range randBytes {
		buf[i] = alphabet[int(b)%len(alphabet)]
	}
	return string(buf), nil
}
