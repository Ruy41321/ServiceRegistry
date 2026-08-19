// Package adminapi serves the operator surface: the browser panel and the
// endpoints behind it.
//
// It listens on its own port, bound to loopback, so it is reachable only
// through an SSH tunnel. That is the first line of defence; the password and
// the session token are the second, for the day the port is exposed by
// mistake.
package adminapi

import (
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Ruy41321/ServiceRegistry/internal/auth"
	"github.com/Ruy41321/ServiceRegistry/internal/httpx"
	"github.com/Ruy41321/ServiceRegistry/internal/ratelimit"
	"github.com/Ruy41321/ServiceRegistry/internal/signing"
	"github.com/Ruy41321/ServiceRegistry/internal/store"
)

// Options configures the admin server.
type Options struct {
	Store          *store.Store
	Signer         *signing.Signer
	Username       string
	PasswordHash   string
	Tokens         *auth.TokenIssuer
	LoginAttempts  int
	LoginWindow    time.Duration
	TrustedProxies []netip.Prefix
	Logger         *slog.Logger
	Now            func() time.Time
}

// Server serves the admin API and panel.
type Server struct {
	store        *store.Store
	signer       *signing.Signer
	username     string
	passwordHash string
	tokens       *auth.TokenIssuer
	attempts     *ratelimit.AttemptLimiter
	trusted      []netip.Prefix
	log          *slog.Logger
	now          func() time.Time

	mu      sync.Mutex
	revoked map[string]time.Time // token id -> expiry, cleared on logout
}

// New builds the admin server.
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
		store:        opts.Store,
		signer:       opts.Signer,
		username:     opts.Username,
		passwordHash: opts.PasswordHash,
		tokens:       opts.Tokens,
		attempts:     ratelimit.NewAttemptLimiter(opts.LoginAttempts, opts.LoginWindow),
		trusted:      opts.TrustedProxies,
		log:          log,
		now:          now,
		revoked:      make(map[string]time.Time),
	}
}

// Handler returns the routed handler for the admin surface.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("POST /admin/api/auth/login", s.handleLogin)
	mux.Handle("POST /admin/api/auth/logout", s.authenticated(s.handleLogout))
	mux.Handle("GET /admin/api/session", s.authenticated(s.handleSession))
	mux.Handle("GET /admin/api/pubkey", s.authenticated(s.handlePubkey))
	mux.Handle("GET /admin/api/services", s.authenticated(s.handleList))
	mux.Handle("POST /admin/api/services", s.authenticated(s.handleCreate))
	mux.Handle("GET /admin/api/services/{key}/{environment}", s.authenticated(s.handleGet))
	mux.Handle("PUT /admin/api/services/{key}/{environment}", s.authenticated(s.handleUpdate))
	mux.Handle("DELETE /admin/api/services/{key}/{environment}", s.authenticated(s.handleDelete))

	mux.Handle("GET /", uiHandler())

	return securityHeaders(mux)
}

// securityHeaders applies a restrictive policy to every response. The panel
// loads only its own script and stylesheet, so no inline code and no external
// origin is ever allowed.
func securityHeaders(next http.Handler) http.Handler {
	const csp = "default-src 'none'; script-src 'self'; style-src 'self'; " +
		"connect-src 'self'; img-src 'self' data:; form-action 'none'; " +
		"base-uri 'none'; frame-ancestors 'none'"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", csp)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type loginResponse struct {
	AccessToken string `json:"accessToken"`
	ExpiresIn   int    `json:"expiresIn"`
	Username    string `json:"username"`
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	client := httpx.ClientIP(r, s.trusted)
	if ok, retryAfter := s.attempts.Allowed(client); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter.Seconds())+1))
		httpx.WriteError(w, http.StatusTooManyRequests, "rate_limited",
			"too many failed attempts, try again later")
		return
	}

	var req loginRequest
	if err := httpx.DecodeJSON(r, &req); err != nil {
		httpx.WriteError(w, http.StatusBadRequest, "invalid_request", "malformed JSON body")
		return
	}

	// Both checks always run: a wrong username and a wrong password take the
	// same path and cost the same, and the response never says which failed.
	userOK := auth.ConstantTimeEquals(req.Username, s.username)
	passOK, err := auth.VerifyPassword(s.passwordHash, req.Password)
	if err != nil {
		s.log.Error("stored admin password hash is unusable", "error", err)
		httpx.WriteError(w, http.StatusInternalServerError, "internal_error", "authentication unavailable")
		return
	}
	if !userOK || !passOK {
		s.attempts.Fail(client)
		s.log.Warn("admin login failed", "client", client)
		httpx.WriteError(w, http.StatusUnauthorized, "invalid_credentials", "invalid username or password")
		return
	}

	token, session, err := s.tokens.Issue(s.username)
	if err != nil {
		s.log.Error("issue token failed", "error", err)
		httpx.WriteError(w, http.StatusInternalServerError, "internal_error", "could not start a session")
		return
	}
	s.attempts.Reset(client)
	s.log.Info("admin login", "client", client)

	httpx.WriteJSON(w, http.StatusOK, loginResponse{
		AccessToken: token,
		ExpiresIn:   int(s.tokens.TTL().Seconds()),
		Username:    session.Username,
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request, session auth.Session) {
	s.revoke(session)
	w.WriteHeader(http.StatusNoContent)
}

type sessionResponse struct {
	Username     string   `json:"username"`
	ExpiresAt    string   `json:"expiresAt"`
	Environments []string `json:"environments"`
}

func (s *Server) handleSession(w http.ResponseWriter, r *http.Request, session auth.Session) {
	httpx.WriteJSON(w, http.StatusOK, sessionResponse{
		Username:     session.Username,
		ExpiresAt:    session.ExpiresAt.Format(time.RFC3339),
		Environments: store.Environments,
	})
}

func (s *Server) handlePubkey(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	httpx.WriteJSON(w, http.StatusOK, map[string]string{
		"publicKey": s.signer.PublicKeyBase64(),
		"keyId":     s.signer.KeyID(),
		"algorithm": "ed25519",
	})
}

func (s *Server) handleList(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	services, err := s.store.List(r.Context())
	if err != nil {
		s.log.Error("list failed", "error", err)
		httpx.WriteError(w, http.StatusInternalServerError, "internal_error", "could not list services")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"services": services})
}

func (s *Server) handleGet(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	svc, err := s.store.Get(r.Context(), r.PathValue("key"), r.PathValue("environment"))
	if err != nil {
		s.writeStoreError(w, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, svc)
}

type serviceRequest struct {
	Key         string `json:"key"`
	Environment string `json:"environment"`
	DisplayName string `json:"displayName"`
	BaseURL     string `json:"baseUrl"`
	Enabled     *bool  `json:"enabled"`
}

func (r serviceRequest) toInput() store.Input {
	enabled := true
	if r.Enabled != nil {
		enabled = *r.Enabled
	}
	return store.Input{
		Key:         r.Key,
		Environment: r.Environment,
		DisplayName: r.DisplayName,
		BaseURL:     r.BaseURL,
		Enabled:     enabled,
	}
}

func (s *Server) handleCreate(w http.ResponseWriter, r *http.Request, session auth.Session) {
	var req serviceRequest
	if err := httpx.DecodeJSON(r, &req); err != nil {
		httpx.WriteError(w, http.StatusBadRequest, "invalid_request", "malformed JSON body")
		return
	}
	svc, err := s.store.Create(r.Context(), req.toInput())
	if err != nil {
		s.writeStoreError(w, err)
		return
	}
	s.log.Info("service created", "key", svc.Key, "environment", svc.Environment,
		"baseUrl", svc.BaseURL, "by", session.Username)
	httpx.WriteJSON(w, http.StatusCreated, svc)
}

func (s *Server) handleUpdate(w http.ResponseWriter, r *http.Request, session auth.Session) {
	var req serviceRequest
	if err := httpx.DecodeJSON(r, &req); err != nil {
		httpx.WriteError(w, http.StatusBadRequest, "invalid_request", "malformed JSON body")
		return
	}
	key, environment := r.PathValue("key"), r.PathValue("environment")
	if req.Key != "" && req.Key != key {
		httpx.WriteError(w, http.StatusBadRequest, "immutable_field",
			"key cannot be changed; delete the record and create a new one")
		return
	}
	if req.Environment != "" && req.Environment != environment {
		httpx.WriteError(w, http.StatusBadRequest, "immutable_field",
			"environment cannot be changed; delete the record and create a new one")
		return
	}

	svc, err := s.store.Update(r.Context(), key, environment, req.toInput())
	if err != nil {
		s.writeStoreError(w, err)
		return
	}
	s.log.Info("service updated", "key", svc.Key, "environment", svc.Environment,
		"baseUrl", svc.BaseURL, "enabled", svc.Enabled, "by", session.Username)
	httpx.WriteJSON(w, http.StatusOK, svc)
}

func (s *Server) handleDelete(w http.ResponseWriter, r *http.Request, session auth.Session) {
	key, environment := r.PathValue("key"), r.PathValue("environment")
	if err := s.store.Delete(r.Context(), key, environment); err != nil {
		s.writeStoreError(w, err)
		return
	}
	s.log.Info("service deleted", "key", key, "environment", environment, "by", session.Username)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) writeStoreError(w http.ResponseWriter, err error) {
	var ve *store.ValidationError
	switch {
	case errors.As(err, &ve):
		httpx.WriteError(w, http.StatusBadRequest, "invalid_"+ve.Field, ve.Error())
	case errors.Is(err, store.ErrNotFound):
		httpx.WriteError(w, http.StatusNotFound, "not_found", "no such service")
	case errors.Is(err, store.ErrConflict):
		httpx.WriteError(w, http.StatusConflict, "conflict",
			"a service with this key already exists in this environment")
	default:
		s.log.Error("store operation failed", "error", err)
		httpx.WriteError(w, http.StatusInternalServerError, "internal_error", "operation failed")
	}
}

type authenticatedHandler func(http.ResponseWriter, *http.Request, auth.Session)

// authenticated rejects any request without a valid, unrevoked bearer token.
func (s *Server) authenticated(next authenticatedHandler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, ok := bearerToken(r)
		if !ok {
			unauthorized(w)
			return
		}
		session, err := s.tokens.Verify(raw)
		if err != nil || s.isRevoked(session) {
			unauthorized(w)
			return
		}
		next(w, r, session)
	})
}

func bearerToken(r *http.Request) (string, bool) {
	header := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if len(header) <= len(prefix) || !strings.EqualFold(header[:len(prefix)], prefix) {
		return "", false
	}
	token := strings.TrimSpace(header[len(prefix):])
	return token, token != ""
}

func unauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="service-registry"`)
	httpx.WriteError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
}

func (s *Server) revoke(session auth.Session) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for id, expiry := range s.revoked {
		if now.After(expiry) {
			delete(s.revoked, id)
		}
	}
	s.revoked[session.ID] = session.ExpiresAt
}

func (s *Server) isRevoked(session auth.Session) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.revoked[session.ID]
	return ok
}
