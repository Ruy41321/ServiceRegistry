// Package config loads and validates the runtime configuration from the
// environment. The service refuses to start when a security-relevant value is
// missing: there are no silent defaults for the signing key, the admin
// password hash or the JWT secret.
package config

import (
	"encoding/base64"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Ruy41321/ServiceRegistry/internal/signing"
)

// Source abstracts the environment so tests can drive Load without touching
// the real process environment or filesystem.
type Source struct {
	Getenv   func(string) string
	ReadFile func(string) ([]byte, error)
}

// OSSource reads from the real process environment and filesystem.
func OSSource() Source {
	return Source{Getenv: os.Getenv, ReadFile: os.ReadFile}
}

// MapSource reads from an in-memory map, with no filesystem access.
func MapSource(env map[string]string) Source {
	return Source{
		Getenv: func(k string) string { return env[k] },
		ReadFile: func(p string) ([]byte, error) {
			return nil, fmt.Errorf("no filesystem available: %s", p)
		},
	}
}

// Config is the validated configuration of the service.
type Config struct {
	PublicPort           int
	AdminPort            int
	AdminBind            string
	AdminAllowPublicBind bool
	DBPath               string
	SigningKeyDER        []byte
	AdminUsername        string
	AdminPasswordHash    string
	JWTSecret            []byte
	TokenTTL             time.Duration
	RateLimitRPM         int
	LoginAttempts        int
	LoginWindow          time.Duration
	TrustedProxies       []netip.Prefix
	LogLevel             slog.Level
}

// PublicAddr is the listen address of the public API.
func (c Config) PublicAddr() string { return fmt.Sprintf("0.0.0.0:%d", c.PublicPort) }

// AdminAddr is the listen address of the admin surface.
func (c Config) AdminAddr() string { return fmt.Sprintf("%s:%d", c.AdminBind, c.AdminPort) }

type problems []string

func (p *problems) addf(format string, args ...any) {
	*p = append(*p, fmt.Sprintf(format, args...))
}

// Load reads every setting from src and returns a validated Config. All
// problems are reported at once so a broken .env can be fixed in one pass.
func Load(src Source) (Config, error) {
	var probs problems
	cfg := Config{}

	cfg.PublicPort = intOr(src, "PUBLIC_PORT", 8080, &probs)
	cfg.AdminPort = intOr(src, "ADMIN_PORT", 9090, &probs)
	if cfg.PublicPort == cfg.AdminPort {
		probs.addf("PUBLIC_PORT and ADMIN_PORT must differ (both are %d)", cfg.PublicPort)
	}
	checkPort(&probs, "PUBLIC_PORT", cfg.PublicPort)
	checkPort(&probs, "ADMIN_PORT", cfg.AdminPort)

	cfg.AdminBind = strOr(src, "ADMIN_BIND", "127.0.0.1")
	cfg.AdminAllowPublicBind = boolOr(src, "ADMIN_ALLOW_PUBLIC_BIND", false, &probs)
	if !cfg.AdminAllowPublicBind && !isLoopback(cfg.AdminBind) {
		probs.addf("ADMIN_BIND=%q is not a loopback address; the admin surface would be reachable "+
			"from the network. Set ADMIN_ALLOW_PUBLIC_BIND=true only if that is intentional",
			cfg.AdminBind)
	}

	cfg.DBPath = strOr(src, "DB_PATH", "/data/registry.db")

	cfg.SigningKeyDER = loadSigningKey(src, &probs)

	cfg.AdminUsername = strOr(src, "ADMIN_USERNAME", "")
	if cfg.AdminUsername == "" {
		probs.addf("ADMIN_USERNAME is required")
	}
	cfg.AdminPasswordHash = strOr(src, "ADMIN_PASSWORD_HASH", "")
	switch {
	case cfg.AdminPasswordHash == "":
		probs.addf("ADMIN_PASSWORD_HASH is required (generate it with: servicereg hashpw)")
	case !strings.HasPrefix(cfg.AdminPasswordHash, argon2idPrefix):
		probs.addf("ADMIN_PASSWORD_HASH must be an Argon2id hash starting with %s", argon2idPrefix)
	}

	secret := strOr(src, "JWT_SECRET", "")
	switch {
	case secret == "":
		probs.addf("JWT_SECRET is required")
	case len(secret) < 32:
		probs.addf("JWT_SECRET must be at least 32 characters (got %d)", len(secret))
	}
	cfg.JWTSecret = []byte(secret)

	cfg.TokenTTL = durationOr(src, "TOKEN_TTL", 30*time.Minute, &probs)
	if cfg.TokenTTL <= 0 || cfg.TokenTTL > 24*time.Hour {
		probs.addf("TOKEN_TTL must be between 1s and 24h (got %s)", cfg.TokenTTL)
	}

	cfg.RateLimitRPM = intOr(src, "RATE_LIMIT_RPM", 60, &probs)
	if cfg.RateLimitRPM <= 0 {
		probs.addf("RATE_LIMIT_RPM must be greater than zero")
	}
	cfg.LoginAttempts = intOr(src, "LOGIN_ATTEMPTS", 5, &probs)
	if cfg.LoginAttempts <= 0 {
		probs.addf("LOGIN_ATTEMPTS must be greater than zero")
	}
	cfg.LoginWindow = durationOr(src, "LOGIN_WINDOW", 15*time.Minute, &probs)
	if cfg.LoginWindow <= 0 {
		probs.addf("LOGIN_WINDOW must be greater than zero")
	}

	cfg.TrustedProxies = prefixes(src, "TRUSTED_PROXIES", &probs)
	cfg.LogLevel = logLevel(src, "LOG_LEVEL", &probs)

	if len(probs) > 0 {
		return Config{}, fmt.Errorf("invalid configuration:\n  - %s", strings.Join(probs, "\n  - "))
	}
	return cfg, nil
}

const argon2idPrefix = "$argon2id$"

func loadSigningKey(src Source, probs *problems) []byte {
	inline := strings.TrimSpace(src.Getenv("REGISTRY_SIGNING_KEY"))
	path := strings.TrimSpace(src.Getenv("REGISTRY_SIGNING_KEY_FILE"))

	switch {
	case inline == "" && path == "":
		probs.addf("REGISTRY_SIGNING_KEY or REGISTRY_SIGNING_KEY_FILE is required " +
			"(generate one with: servicereg keygen)")
		return nil
	case inline != "" && path != "":
		probs.addf("set either REGISTRY_SIGNING_KEY or REGISTRY_SIGNING_KEY_FILE, not both")
		return nil
	case path != "":
		raw, err := src.ReadFile(path)
		if err != nil {
			probs.addf("REGISTRY_SIGNING_KEY_FILE: %v", err)
			return nil
		}
		inline = strings.TrimSpace(string(raw))
	}

	der, err := base64.StdEncoding.DecodeString(inline)
	if err != nil {
		probs.addf("signing key is not valid base64: %v", err)
		return nil
	}
	// Parsed here rather than at first use, so an unusable key is reported
	// alongside every other configuration problem instead of after them.
	if _, err := signing.NewSigner(der); err != nil {
		probs.addf("signing key is not a usable P-256 private key: %v", err)
		return nil
	}
	return der
}

func checkPort(probs *problems, key string, port int) {
	if port < 1 || port > 65535 {
		probs.addf("%s must be between 1 and 65535 (got %d)", key, port)
	}
}

func strOr(src Source, key, def string) string {
	if v := strings.TrimSpace(src.Getenv(key)); v != "" {
		return v
	}
	return def
}

func intOr(src Source, key string, def int, probs *problems) int {
	raw := strings.TrimSpace(src.Getenv(key))
	if raw == "" {
		return def
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		probs.addf("%s must be an integer (got %q)", key, raw)
		return def
	}
	return v
}

func boolOr(src Source, key string, def bool, probs *problems) bool {
	raw := strings.TrimSpace(src.Getenv(key))
	if raw == "" {
		return def
	}
	v, err := strconv.ParseBool(raw)
	if err != nil {
		probs.addf("%s must be a boolean (got %q)", key, raw)
		return def
	}
	return v
}

func durationOr(src Source, key string, def time.Duration, probs *problems) time.Duration {
	raw := strings.TrimSpace(src.Getenv(key))
	if raw == "" {
		return def
	}
	v, err := time.ParseDuration(raw)
	if err != nil {
		probs.addf("%s must be a duration such as 30m (got %q)", key, raw)
		return def
	}
	return v
}

func prefixes(src Source, key string, probs *problems) []netip.Prefix {
	raw := strings.TrimSpace(src.Getenv(key))
	if raw == "" {
		return nil
	}
	var out []netip.Prefix
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		p, err := netip.ParsePrefix(part)
		if err != nil {
			probs.addf("%s: %q is not a CIDR block such as 172.16.0.0/12", key, part)
			continue
		}
		out = append(out, p)
	}
	return out
}

func logLevel(src Source, key string, probs *problems) slog.Level {
	switch strings.ToLower(strOr(src, key, "info")) {
	case "debug":
		return slog.LevelDebug
	case "info":
		return slog.LevelInfo
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		probs.addf("%s must be one of debug, info, warn, error", key)
		return slog.LevelInfo
	}
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return addr.IsLoopback()
}
