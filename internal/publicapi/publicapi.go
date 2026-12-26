// Package publicapi serves the read-only endpoint clients use to discover
// where a service currently lives. It is unauthenticated by design: a launcher
// has no credentials before it knows where the backend is, and an endpoint
// address is not a secret. Integrity, not confidentiality, is what matters
// here, and that is what the signature provides.
package publicapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"github.com/Ruy41321/ServiceRegistry/internal/httpx"
	"github.com/Ruy41321/ServiceRegistry/internal/ratelimit"
	"github.com/Ruy41321/ServiceRegistry/internal/signing"
	"github.com/Ruy41321/ServiceRegistry/internal/store"
)

// CacheTTL is how long a client may reuse an answer. The issuedAt stamp is
// truncated to the same window so that repeated requests inside it produce
// byte-identical responses, which is what makes the ETag meaningful.
const CacheTTL = 30 * time.Second

// Options configures the public server.
type Options struct {
	Store          *store.Store
	Signer         *signing.Signer
	RateLimitRPM   int
	TrustedProxies []netip.Prefix
	Logger         *slog.Logger
	Now            func() time.Time
}

// Server serves the public API.
type Server struct {
	store   *store.Store
	signer  *signing.Signer
	limiter *ratelimit.Limiter
	trusted []netip.Prefix
	log     *slog.Logger
	now     func() time.Time
}

// New builds the public server.
func New(opts Options) *Server {
	log := opts.Logger
	if log == nil {
		log = slog.Default()
	}
	now := opts.Now
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	return &Server{
		store:   opts.Store,
		signer:  opts.Signer,
		limiter: ratelimit.New(opts.RateLimitRPM),
		trusted: opts.TrustedProxies,
		log:     log,
		now:     now,
	}
}

// servicePayload is what gets signed for a single service. Clients must treat
// baseUrl as the value to use and issuedAt as the freshness of the claim.
type servicePayload struct {
	Key         string `json:"key"`
	Environment string `json:"environment"`
	DisplayName string `json:"displayName"`
	BaseURL     string `json:"baseUrl"`
	UpdatedAt   string `json:"updatedAt"`
	IssuedAt    string `json:"issuedAt"`
}

type listPayload struct {
	Services []servicePayload `json:"services"`
	IssuedAt string           `json:"issuedAt"`
}

type pubkeyResponse struct {
	PublicKey string `json:"publicKey"`
	KeyID     string `json:"keyId"`
	Algorithm string `json:"algorithm"`
}

// Handler returns the routed handler for the public API.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /v1/services/{key}", s.rateLimited(http.HandlerFunc(s.handleGetService)))
	mux.Handle("GET /v1/services", s.rateLimited(http.HandlerFunc(s.handleListServices)))
	mux.Handle("GET /v1/pubkey", s.rateLimited(http.HandlerFunc(s.handlePubkey)))
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /readyz", s.handleReady)
	mux.HandleFunc("/", s.handleNotFound)
	return allowAnySite(mux)
}

// allowAnySite lets clients that run in a browser, such as a game's web build,
// read the answers from any site: they are public and carry no credentials.
func allowAnySite(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Expose-Headers", "Retry-After")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) rateLimited(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		client := httpx.ClientIP(r, s.trusted)
		if ok, retryAfter := s.limiter.Allow(client); !ok {
			w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter.Seconds()+0.999)))
			httpx.WriteError(w, http.StatusTooManyRequests, "rate_limited",
				"too many requests, slow down")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleGetService(w http.ResponseWriter, r *http.Request) {
	key := r.PathValue("key")
	if err := store.ValidateKey(key); err != nil {
		httpx.WriteError(w, http.StatusBadRequest, "invalid_key", err.Error())
		return
	}
	environment, err := store.ValidateEnvironment(r.URL.Query().Get("environment"))
	if err != nil {
		httpx.WriteError(w, http.StatusBadRequest, "invalid_environment", err.Error())
		return
	}

	svc, err := s.store.GetEnabled(r.Context(), key, environment)
	if errors.Is(err, store.ErrNotFound) {
		// A disabled record answers exactly like a missing one: the public
		// surface must not leak that a service exists but is switched off.
		httpx.WriteError(w, http.StatusNotFound, "not_found",
			fmt.Sprintf("no service %q registered for environment %q", key, environment))
		return
	}
	if err != nil {
		s.log.Error("lookup failed", "key", key, "environment", environment, "error", err)
		httpx.WriteError(w, http.StatusInternalServerError, "internal_error", "lookup failed")
		return
	}

	s.writeSigned(w, s.payloadFor(svc))
}

func (s *Server) handleListServices(w http.ResponseWriter, r *http.Request) {
	services, err := s.store.ListEnabled(r.Context())
	if err != nil {
		s.log.Error("list failed", "error", err)
		httpx.WriteError(w, http.StatusInternalServerError, "internal_error", "lookup failed")
		return
	}
	payload := listPayload{Services: make([]servicePayload, 0, len(services)), IssuedAt: s.issuedAt()}
	for _, svc := range services {
		payload.Services = append(payload.Services, s.payloadFor(svc))
	}
	s.writeSigned(w, payload)
}

func (s *Server) handlePubkey(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "public, max-age=300")
	httpx.WriteJSON(w, http.StatusOK, pubkeyResponse{
		PublicKey: s.signer.PublicKeyBase64(),
		KeyID:     s.signer.KeyID(),
		Algorithm: signing.Algorithm,
	})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	httpx.WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := s.store.Ping(ctx); err != nil {
		httpx.WriteError(w, http.StatusServiceUnavailable, "not_ready", "database unavailable")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]string{"status": "ready"})
}

func (s *Server) handleNotFound(w http.ResponseWriter, r *http.Request) {
	httpx.WriteError(w, http.StatusNotFound, "not_found", "unknown endpoint")
}

func (s *Server) payloadFor(svc store.Service) servicePayload {
	return servicePayload{
		Key:         svc.Key,
		Environment: svc.Environment,
		DisplayName: svc.DisplayName,
		BaseURL:     svc.BaseURL,
		UpdatedAt:   svc.UpdatedAt.Format(time.RFC3339),
		IssuedAt:    s.issuedAt(),
	}
}

func (s *Server) issuedAt() string {
	return s.now().UTC().Truncate(CacheTTL).Format(time.RFC3339)
}

func (s *Server) writeSigned(w http.ResponseWriter, payload any) {
	env, err := s.signer.Envelope(payload)
	if err != nil {
		s.log.Error("sign response failed", "error", err)
		httpx.WriteError(w, http.StatusInternalServerError, "internal_error", "could not sign response")
		return
	}
	w.Header().Set("Cache-Control", "public, max-age="+strconv.Itoa(int(CacheTTL.Seconds())))
	w.Header().Set("ETag", etag(env.Payload))
	httpx.WriteJSON(w, http.StatusOK, env)
}

// etag derives a short, quoted entity tag from the payload.
//
// From the payload and not from the signature: ECDSA draws a fresh nonce for
// every signature, so two responses carrying identical content have different
// signatures. Hashing those would produce an entity tag that never matches and
// a cache that never hits.
func etag(payload string) string {
	sum := sha256.Sum256([]byte(payload))
	return `"` + hex.EncodeToString(sum[:16]) + `"`
}
