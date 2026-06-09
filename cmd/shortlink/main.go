package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"path/filepath"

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

	svc := handler.NewService(handler.ServiceConfig{
		Redis:        redisClient,
		AdminDir:     cfg.Server.AdminDir,
		RedirectMode: cfg.Server.RedirectMode,
		FrameSecret:  cfg.Security.APISecret,
		Verifier:     verifier,
		Robots:       robots,
	})

	server := &http.Server{
		Addr:         cfg.Server.Addr,
		Handler:      svc.Router(),
		ReadTimeout:  cfg.Server.ReadTimeout,
		WriteTimeout: cfg.Server.WriteTimeout,
		IdleTimeout:  cfg.Server.IdleTimeout,
	}

	log.Printf("shortlink gateway listening on %s", cfg.Server.Addr)
	log.Fatal(server.ListenAndServe())
}
