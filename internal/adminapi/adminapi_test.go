package adminapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Ruy41321/ServiceRegistry/internal/auth"
	"github.com/Ruy41321/ServiceRegistry/internal/signing"
	"github.com/Ruy41321/ServiceRegistry/internal/store"
)

const (
	testPassword = "correct horse battery staple"
	testSecret   = "kkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkk"
)

type fixture struct {
	handler http.Handler
	store   *store.Store
	token   string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()

	st, err := store.Open(filepath.Join(t.TempDir(), "registry.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { st.Close() })

	key, err := signing.GeneratePrivateKey()
	if err != nil {
		t.Fatalf("GeneratePrivateKey: %v", err)
	}
	signer, err := signing.NewSigner(key)
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	hash, err := auth.HashPassword(testPassword)
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	tokens := auth.NewTokenIssuer([]byte(testSecret), 30*time.Minute)

	srv := New(Options{
		Store:         st,
		Signer:        signer,
		Username:      "admin",
		PasswordHash:  hash,
		Tokens:        tokens,
		LoginAttempts: 3,
		LoginWindow:   15 * time.Minute,
	})
	return &fixture{handler: srv.Handler(), store: st}
}

func (f *fixture) do(t *testing.T, method, target string, body any, token string) *httptest.ResponseRecorder {
	t.Helper()

	var reader *bytes.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		reader = bytes.NewReader(raw)
	} else {
		reader = bytes.NewReader(nil)
	}

	req := httptest.NewRequest(method, target, reader)
	req.RemoteAddr = "127.0.0.1:52000"
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	return rec
}

// login authenticates and caches the token for later calls.
func (f *fixture) login(t *testing.T) string {
	t.Helper()
	if f.token != "" {
		return f.token
	}
	rec := f.do(t, http.MethodPost, "/admin/api/auth/login",
		map[string]string{"username": "admin", "password": testPassword}, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("login status = %d, body = %s", rec.Code, rec.Body)
	}
	var res loginResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatalf("unmarshal login response: %v", err)
	}
	f.token = res.AccessToken
	return f.token
}

func sampleBody() map[string]any {
	return map[string]any{
		"key":         "game-launcher-api",
		"environment": "production",
		"displayName": "Game Launcher API",
		"baseUrl":     "https://api.example.com/api/v1/",
		"enabled":     true,
	}
}

/* ------------------------------------------------------------------ auth */

func TestLoginSucceedsWithCorrectCredentials(t *testing.T) {
	f := newFixture(t)
	rec := f.do(t, http.MethodPost, "/admin/api/auth/login",
		map[string]string{"username": "admin", "password": testPassword}, "")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body)
	}
	var res loginResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if res.AccessToken == "" {
		t.Error("no access token returned")
	}
	if res.ExpiresIn != int((30 * time.Minute).Seconds()) {
		t.Errorf("expiresIn = %d", res.ExpiresIn)
	}
}

func TestLoginRejectsWrongCredentials(t *testing.T) {
	f := newFixture(t)

	for _, tc := range []struct {
		name     string
		username string
		password string
	}{
		{"wrong password", "admin", "guess"},
		{"wrong username", "root", testPassword},
		{"empty credentials", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := f.do(t, http.MethodPost, "/admin/api/auth/login",
				map[string]string{"username": tc.username, "password": tc.password}, "")
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", rec.Code)
			}
			// The message must not reveal which half was wrong.
			if body := rec.Body.String(); strings.Contains(body, "username or password") == false {
				t.Errorf("body = %s, want a generic message", body)
			}
		})
	}
}

func TestLoginLocksOutAfterRepeatedFailures(t *testing.T) {
	f := newFixture(t)

	for range 3 {
		rec := f.do(t, http.MethodPost, "/admin/api/auth/login",
			map[string]string{"username": "admin", "password": "guess"}, "")
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", rec.Code)
		}
	}

	rec := f.do(t, http.MethodPost, "/admin/api/auth/login",
		map[string]string{"username": "admin", "password": "guess"}, "")
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429 after three failures", rec.Code)
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Error("missing Retry-After header")
	}

	// Even the correct password is refused while the lockout lasts.
	rec = f.do(t, http.MethodPost, "/admin/api/auth/login",
		map[string]string{"username": "admin", "password": testPassword}, "")
	if rec.Code != http.StatusTooManyRequests {
		t.Errorf("status = %d, want 429: the lockout must not be bypassable", rec.Code)
	}
}

func TestProtectedRoutesRequireAValidToken(t *testing.T) {
	f := newFixture(t)
	foreign := auth.NewTokenIssuer([]byte(strings.Repeat("x", 32)), time.Minute)
	foreignToken, _, err := foreign.Issue("admin")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	for _, tc := range []struct{ name, token string }{
		{"no token", ""},
		{"garbage token", "not-a-jwt"},
		{"token from another secret", foreignToken},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, route := range []struct{ method, path string }{
				{http.MethodGet, "/admin/api/services"},
				{http.MethodPost, "/admin/api/services"},
				{http.MethodGet, "/admin/api/session"},
				{http.MethodGet, "/admin/api/pubkey"},
				{http.MethodPut, "/admin/api/services/game-launcher-api/production"},
				{http.MethodDelete, "/admin/api/services/game-launcher-api/production"},
			} {
				rec := f.do(t, route.method, route.path, nil, tc.token)
				if rec.Code != http.StatusUnauthorized {
					t.Errorf("%s %s status = %d, want 401", route.method, route.path, rec.Code)
				}
			}
		})
	}
}

func TestExpiredTokenIsRejected(t *testing.T) {
	f := newFixture(t)

	// A negative lifetime mints a token that is already past its expiry,
	// signed with the very secret the server trusts.
	stale := auth.NewTokenIssuer([]byte(testSecret), -time.Minute)
	token, _, err := stale.Issue("admin")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	rec := f.do(t, http.MethodGet, "/admin/api/services", nil, token)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401 for an expired token", rec.Code)
	}
}

func TestLogoutRevokesTheToken(t *testing.T) {
	f := newFixture(t)
	token := f.login(t)

	if rec := f.do(t, http.MethodPost, "/admin/api/auth/logout", nil, token); rec.Code != http.StatusNoContent {
		t.Fatalf("logout status = %d", rec.Code)
	}
	rec := f.do(t, http.MethodGet, "/admin/api/services", nil, token)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401: the token must stop working after logout", rec.Code)
	}
}

func TestSessionReportsTheOperator(t *testing.T) {
	f := newFixture(t)
	token := f.login(t)

	rec := f.do(t, http.MethodGet, "/admin/api/session", nil, token)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	var res sessionResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if res.Username != "admin" {
		t.Errorf("username = %q", res.Username)
	}
	if len(res.Environments) == 0 {
		t.Error("environments must be advertised to the panel")
	}
}

/* ------------------------------------------------------------------ CRUD */

func TestServiceLifecycle(t *testing.T) {
	f := newFixture(t)
	token := f.login(t)

	rec := f.do(t, http.MethodPost, "/admin/api/services", sampleBody(), token)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create status = %d, body = %s", rec.Code, rec.Body)
	}
	var created store.Service
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if created.BaseURL != "https://api.example.com/api/v1/" {
		t.Errorf("baseUrl = %q", created.BaseURL)
	}

	rec = f.do(t, http.MethodGet, "/admin/api/services", nil, token)
	if rec.Code != http.StatusOK {
		t.Fatalf("list status = %d", rec.Code)
	}
	var list struct {
		Services []store.Service `json:"services"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(list.Services) != 1 {
		t.Fatalf("services = %d, want 1", len(list.Services))
	}

	update := map[string]any{
		"displayName": "Game Launcher API",
		"baseUrl":     "https://203.0.113.10:8443/api/v1/",
		"enabled":     false,
	}
	rec = f.do(t, http.MethodPut, "/admin/api/services/game-launcher-api/production", update, token)
	if rec.Code != http.StatusOK {
		t.Fatalf("update status = %d, body = %s", rec.Code, rec.Body)
	}
	var updated store.Service
	if err := json.Unmarshal(rec.Body.Bytes(), &updated); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if updated.BaseURL != "https://203.0.113.10:8443/api/v1/" || updated.Enabled {
		t.Errorf("updated = %+v", updated)
	}

	rec = f.do(t, http.MethodGet, "/admin/api/services/game-launcher-api/production", nil, token)
	if rec.Code != http.StatusOK {
		t.Fatalf("get status = %d", rec.Code)
	}

	rec = f.do(t, http.MethodDelete, "/admin/api/services/game-launcher-api/production", nil, token)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete status = %d", rec.Code)
	}
	if _, err := f.store.Get(context.Background(), "game-launcher-api", "production"); err == nil {
		t.Error("the record survived the delete")
	}
}

func TestCreateRejectsDuplicateWithConflict(t *testing.T) {
	f := newFixture(t)
	token := f.login(t)

	if rec := f.do(t, http.MethodPost, "/admin/api/services", sampleBody(), token); rec.Code != http.StatusCreated {
		t.Fatalf("first create status = %d", rec.Code)
	}
	rec := f.do(t, http.MethodPost, "/admin/api/services", sampleBody(), token)
	if rec.Code != http.StatusConflict {
		t.Fatalf("second create status = %d, want 409", rec.Code)
	}
}

func TestCreateRejectsInvalidBaseURL(t *testing.T) {
	f := newFixture(t)
	token := f.login(t)

	for _, bad := range []string{"javascript:alert(1)", "/relative/path", "ftp://example.com/", ""} {
		body := sampleBody()
		body["baseUrl"] = bad
		rec := f.do(t, http.MethodPost, "/admin/api/services", body, token)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("baseUrl %q status = %d, want 400", bad, rec.Code)
		}
	}
}

func TestUpdateRefusesToRenameARecord(t *testing.T) {
	f := newFixture(t)
	token := f.login(t)
	if rec := f.do(t, http.MethodPost, "/admin/api/services", sampleBody(), token); rec.Code != http.StatusCreated {
		t.Fatalf("create status = %d", rec.Code)
	}

	body := sampleBody()
	body["key"] = "another-key"
	rec := f.do(t, http.MethodPut, "/admin/api/services/game-launcher-api/production", body, token)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400 when the key differs from the path", rec.Code)
	}

	body = sampleBody()
	body["environment"] = "staging"
	rec = f.do(t, http.MethodPut, "/admin/api/services/game-launcher-api/production", body, token)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400 when the environment differs from the path", rec.Code)
	}
}

func TestUpdateAndDeleteReportMissingRecords(t *testing.T) {
	f := newFixture(t)
	token := f.login(t)

	rec := f.do(t, http.MethodPut, "/admin/api/services/ghost/production", sampleBody(), token)
	if rec.Code != http.StatusBadRequest && rec.Code != http.StatusNotFound {
		t.Errorf("update status = %d", rec.Code)
	}
	rec = f.do(t, http.MethodDelete, "/admin/api/services/ghost/production", nil, token)
	if rec.Code != http.StatusNotFound {
		t.Errorf("delete status = %d, want 404", rec.Code)
	}
}

func TestMalformedBodyIsRejected(t *testing.T) {
	f := newFixture(t)
	token := f.login(t)

	req := httptest.NewRequest(http.MethodPost, "/admin/api/services",
		strings.NewReader("{not json"))
	req.Header.Set("Authorization", "Bearer "+token)
	req.RemoteAddr = "127.0.0.1:52000"
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
}

/* -------------------------------------------------------------------- UI */

func TestPanelIsServedWithARestrictivePolicy(t *testing.T) {
	f := newFixture(t)

	rec := f.do(t, http.MethodGet, "/", nil, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "Service Registry") {
		t.Error("the panel HTML was not served")
	}

	csp := rec.Header().Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'none'", "script-src 'self'", "frame-ancestors 'none'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP %q is missing %q", csp, want)
		}
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control = %q", rec.Header().Get("Cache-Control"))
	}

	for _, asset := range []string{"/app.css", "/app.js"} {
		if rec := f.do(t, http.MethodGet, asset, nil, ""); rec.Code != http.StatusOK {
			t.Errorf("%s status = %d", asset, rec.Code)
		}
	}
}
