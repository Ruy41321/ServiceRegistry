package config

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/Ruy41321/ServiceRegistry/internal/signing"
)

// testSigningKey is one P-256 key, generated once for the whole file: key
// generation is the slowest thing these tests would otherwise repeat.
var testSigningKey = mustGenerateKey()

func mustGenerateKey() string {
	der, err := signing.GeneratePrivateKey()
	if err != nil {
		panic(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

func validEnv() map[string]string {
	return map[string]string{
		"REGISTRY_SIGNING_KEY": testSigningKey,
		"ADMIN_USERNAME":       "admin",
		"ADMIN_PASSWORD_HASH":  "$argon2id$v=19$m=65536,t=3,p=2$c29tZXNhbHQ$aGFzaA",
		"JWT_SECRET":           strings.Repeat("s", 32),
	}
}

func TestLoadAppliesDefaults(t *testing.T) {
	cfg, err := Load(MapSource(validEnv()))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.PublicPort != 8080 || cfg.AdminPort != 9090 {
		t.Errorf("ports = %d/%d, want 8080/9090", cfg.PublicPort, cfg.AdminPort)
	}
	if cfg.AdminBind != "127.0.0.1" {
		t.Errorf("AdminBind = %q, want 127.0.0.1", cfg.AdminBind)
	}
	if cfg.TokenTTL != 30*time.Minute {
		t.Errorf("TokenTTL = %s, want 30m", cfg.TokenTTL)
	}
	if cfg.RateLimitRPM != 60 {
		t.Errorf("RateLimitRPM = %d, want 60", cfg.RateLimitRPM)
	}
	if _, err := signing.NewSigner(cfg.SigningKeyDER); err != nil {
		t.Errorf("the loaded signing key is unusable: %v", err)
	}
	if got := cfg.AdminAddr(); got != "127.0.0.1:9090" {
		t.Errorf("AdminAddr = %q", got)
	}
	if got := cfg.PublicAddr(); got != "0.0.0.0:8080" {
		t.Errorf("PublicAddr = %q", got)
	}
}

func TestLoadRejectsMissingSecrets(t *testing.T) {
	_, err := Load(MapSource(map[string]string{}))
	if err == nil {
		t.Fatal("expected an error for an empty environment")
	}
	for _, want := range []string{"REGISTRY_SIGNING_KEY", "ADMIN_USERNAME", "ADMIN_PASSWORD_HASH", "JWT_SECRET"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error does not mention %s:\n%v", want, err)
		}
	}
}

func TestLoadRejectsBadValues(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(map[string]string)
		want   string
	}{
		{"same ports", func(e map[string]string) {
			e["PUBLIC_PORT"] = "8080"
			e["ADMIN_PORT"] = "8080"
		}, "must differ"},
		{"port out of range", func(e map[string]string) { e["PUBLIC_PORT"] = "70000" }, "between 1 and 65535"},
		{"non loopback admin bind", func(e map[string]string) { e["ADMIN_BIND"] = "0.0.0.0" }, "not a loopback"},
		{"short jwt secret", func(e map[string]string) { e["JWT_SECRET"] = "short" }, "at least 32 characters"},
		{"password hash not argon2id", func(e map[string]string) { e["ADMIN_PASSWORD_HASH"] = "$2y$10$abc" }, "Argon2id"},
		{"signing key not base64", func(e map[string]string) { e["REGISTRY_SIGNING_KEY"] = "not base64!!" }, "not valid base64"},
		{"signing key not a P-256 key", func(e map[string]string) {
			e["REGISTRY_SIGNING_KEY"] = base64.StdEncoding.EncodeToString([]byte("nonsense"))
		}, "not a usable P-256 private key"},
		{"both signing key sources", func(e map[string]string) { e["REGISTRY_SIGNING_KEY_FILE"] = "/run/key" }, "not both"},
		{"bad ttl", func(e map[string]string) { e["TOKEN_TTL"] = "48h" }, "TOKEN_TTL must be between"},
		{"bad duration syntax", func(e map[string]string) { e["TOKEN_TTL"] = "soon" }, "must be a duration"},
		{"bad rate limit", func(e map[string]string) { e["RATE_LIMIT_RPM"] = "0" }, "greater than zero"},
		{"bad trusted proxy", func(e map[string]string) { e["TRUSTED_PROXIES"] = "172.16.0.1" }, "is not a CIDR"},
		{"bad log level", func(e map[string]string) { e["LOG_LEVEL"] = "verbose" }, "must be one of"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env := validEnv()
			tc.mutate(env)
			_, err := Load(MapSource(env))
			if err == nil {
				t.Fatal("expected an error")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

func TestLoadAcceptsPublicAdminBindWhenExplicit(t *testing.T) {
	env := validEnv()
	env["ADMIN_BIND"] = "0.0.0.0"
	env["ADMIN_ALLOW_PUBLIC_BIND"] = "true"
	cfg, err := Load(MapSource(env))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.AdminAddr() != "0.0.0.0:9090" {
		t.Errorf("AdminAddr = %q", cfg.AdminAddr())
	}
}

func TestLoadReadsSigningKeyFromFile(t *testing.T) {
	env := validEnv()
	key := testSigningKey
	delete(env, "REGISTRY_SIGNING_KEY")
	env["REGISTRY_SIGNING_KEY_FILE"] = "/run/secrets/key"

	src := Source{
		Getenv: func(k string) string { return env[k] },
		ReadFile: func(p string) ([]byte, error) {
			if p != "/run/secrets/key" {
				t.Fatalf("unexpected path %q", p)
			}
			return []byte(key + "\n"), nil
		},
	}
	cfg, err := Load(src)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if _, err := signing.NewSigner(cfg.SigningKeyDER); err != nil {
		t.Errorf("the signing key read from the file is unusable: %v", err)
	}
}

func TestLoadParsesTrustedProxies(t *testing.T) {
	env := validEnv()
	env["TRUSTED_PROXIES"] = "172.16.0.0/12, 10.0.0.0/8"
	cfg, err := Load(MapSource(env))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(cfg.TrustedProxies) != 2 {
		t.Fatalf("TrustedProxies = %v, want 2 entries", cfg.TrustedProxies)
	}
}
