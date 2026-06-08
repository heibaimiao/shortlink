package security

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"shortlink/internal/redisclient"
)

const (
	HeaderAPIKey    = "X-API-Key"
	HeaderTimestamp = "X-Timestamp"
	HeaderNonce     = "X-Nonce"
	HeaderSignature = "X-Signature"
)

type VerifierConfig struct {
	APIKey        string
	APISecret     string
	TimestampSkew time.Duration
	NonceTTL      time.Duration
	Redis         *redisclient.Client
}

type Verifier struct {
	cfg VerifierConfig
}

func NewVerifier(cfg VerifierConfig) *Verifier {
	if cfg.TimestampSkew == 0 {
		cfg.TimestampSkew = 60 * time.Second
	}
	if cfg.NonceTTL == 0 {
		cfg.NonceTTL = 5 * time.Minute
	}
	return &Verifier{cfg: cfg}
}

func (v *Verifier) Verify(ctx context.Context, req *http.Request, body []byte) error {
	apiKey := req.Header.Get(HeaderAPIKey)
	if apiKey == "" || apiKey != v.cfg.APIKey {
		return errors.New("invalid api key")
	}
	tsRaw := req.Header.Get(HeaderTimestamp)
	nonce := req.Header.Get(HeaderNonce)
	sig := req.Header.Get(HeaderSignature)
	if tsRaw == "" || nonce == "" || sig == "" {
		return errors.New("missing signature headers")
	}
	ts, err := strconv.ParseInt(tsRaw, 10, 64)
	if err != nil {
		return errors.New("invalid timestamp")
	}
	now := time.Now().Unix()
	if abs64(now-ts) > int64(v.cfg.TimestampSkew.Seconds()) {
		return errors.New("timestamp expired")
	}

	expected := Sign(apiKey, tsRaw, nonce, body, v.cfg.APISecret)
	if !hmac.Equal([]byte(strings.ToLower(expected)), []byte(strings.ToLower(sig))) {
		return errors.New("signature mismatch")
	}

	ok, err := v.cfg.Redis.SetNXWithTTL(ctx, "nonce:"+nonce, "1", v.cfg.NonceTTL)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("nonce already used")
	}
	return nil
}

func Sign(apiKey, timestamp, nonce string, body []byte, secret string) string {
	msg := apiKey + "|" + timestamp + "|" + nonce + "|" + string(body)
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(msg))
	return hex.EncodeToString(mac.Sum(nil))
}

func abs64(v int64) int64 {
	if v < 0 {
		return -v
	}
	return v
}
