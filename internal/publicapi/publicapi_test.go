package publicapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/Ruy41321/ServiceRegistry/internal/signing"
	"github.com/Ruy41321/ServiceRegistry/internal/store"
)

type fixture struct {
	server  *Server
	handler http.Handler
	store   *store.Store
	signer  *signing.Signer
}

func newFixture(t *testing.T, rpm int) *fixture {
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

	srv := New(Options{Store: st, Signer: signer, RateLimitRPM: rpm})
	return &fixture{server: srv, handler: srv.Handler(), store: st, signer: signer}
}

func (f *fixture) seed(t *testing.T, in store.Input) {
	t.Helper()
	if _, err := f.store.Create(context.Background(), in); err != nil {
		t.Fatalf("seed %s/%s: %v", in.Key, in.Environment, err)
	}
}

func (f *fixture) get(t *testing.T, target string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, target, nil)
	req.RemoteAddr = "203.0.113.5:40000"
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	return rec
}

func sampleInput() store.Input {
	return store.Input{
		Key:         "game-launcher-api",
		Environment: "production",
		DisplayName: "Game Launcher API",
		BaseURL:     "https://api.example.com/api/v1/",
		Enabled:     true,
	}
}

// decodeVerified decodes the envelope and verifies the signature exactly the
// way a client would, then unmarshals the payload into v.
func decodeVerified(t *testing.T, f *fixture, body []byte, v any) signing.Envelope {
	t.Helper()
	var env signing.Envelope
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatalf("unmarshal envelope: %v (body: %s)", err, body)
	}
	payload, err := signing.Verify(f.signer.PublicKeyDER(), env)
	if err != nil {
		t.Fatalf("signature verification failed: %v", err)
	}
	if err := json.Unmarshal(payload, v); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	return env
}

func TestGetServiceReturnsASignedEndpoint(t *testing.T) {
	f := newFixture(t, 100)
	f.seed(t, sampleInput())

	rec := f.get(t, "/v1/services/game-launcher-api")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body)
	}

	var payload servicePayload
	env := decodeVerified(t, f, rec.Body.Bytes(), &payload)

	if env.KeyID != f.signer.KeyID() {
		t.Errorf("keyId = %q, want %q", env.KeyID, f.signer.KeyID())
	}
	if payload.BaseURL != "https://api.example.com/api/v1/" {
		t.Errorf("baseUrl = %q", payload.BaseURL)
	}
	if payload.Environment != "production" {
		t.Errorf("environment = %q, want production (the default)", payload.Environment)
	}
	if payload.IssuedAt == "" || payload.UpdatedAt == "" {
		t.Error("issuedAt and updatedAt must be present")
	}
	if rec.Header().Get("ETag") == "" {
		t.Error("missing ETag")
	}
	if rec.Header().Get("Cache-Control") == "" {
		t.Error("missing Cache-Control")
	}
}

func TestGetServiceHonoursTheEnvironmentParameter(t *testing.T) {
	f := newFixture(t, 100)
	f.seed(t, sampleInput())
	staging := sampleInput()
	staging.Environment = "staging"
	staging.BaseURL = "https://staging.example.com/api/v1/"
	f.seed(t, staging)

	rec := f.get(t, "/v1/services/game-launcher-api?environment=staging")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body)
	}
	var payload servicePayload
	decodeVerified(t, f, rec.Body.Bytes(), &payload)
	if payload.BaseURL != "https://staging.example.com/api/v1/" {
		t.Errorf("baseUrl = %q", payload.BaseURL)
	}
}

func TestGetServiceRejectsUnknownRecords(t *testing.T) {
	f := newFixture(t, 100)

	if rec := f.get(t, "/v1/services/does-not-exist"); rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404", rec.Code)
	}
}

func TestDisabledServiceLooksExactlyLikeAMissingOne(t *testing.T) {
	f := newFixture(t, 100)
	in := sampleInput()
	in.Enabled = false
	f.seed(t, in)

	disabled := f.get(t, "/v1/services/game-launcher-api")
	missing := f.get(t, "/v1/services/never-registered")

	if disabled.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", disabled.Code)
	}
	if got, want := errorCode(t, disabled.Body.Bytes()), errorCode(t, missing.Body.Bytes()); got != want {
		t.Errorf("error code = %q, want the same as a missing record (%q)", got, want)
	}
}

func TestGetServiceRejectsInvalidInput(t *testing.T) {
	f := newFixture(t, 100)

	if rec := f.get(t, "/v1/services/NOT_A_SLUG"); rec.Code != http.StatusBadRequest {
		t.Errorf("invalid key status = %d, want 400", rec.Code)
	}
	if rec := f.get(t, "/v1/services/game-launcher-api?environment=qa"); rec.Code != http.StatusBadRequest {
		t.Errorf("invalid environment status = %d, want 400", rec.Code)
	}
}

func TestListReturnsOnlyEnabledServices(t *testing.T) {
	f := newFixture(t, 100)
	f.seed(t, sampleInput())
	hidden := sampleInput()
	hidden.Key = "hidden-api"
	hidden.Enabled = false
	f.seed(t, hidden)

	rec := f.get(t, "/v1/services")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body)
	}
	var payload listPayload
	decodeVerified(t, f, rec.Body.Bytes(), &payload)
	if len(payload.Services) != 1 {
		t.Fatalf("services = %d, want 1", len(payload.Services))
	}
	if payload.Services[0].Key != "game-launcher-api" {
		t.Errorf("key = %q", payload.Services[0].Key)
	}
}

func TestPubkeyExposesTheVerificationKey(t *testing.T) {
	f := newFixture(t, 100)

	rec := f.get(t, "/v1/pubkey")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	var got pubkeyResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.PublicKey != f.signer.PublicKeyBase64() {
		t.Errorf("publicKey = %q", got.PublicKey)
	}
	if got.Algorithm != signing.Algorithm {
		t.Errorf("algorithm = %q, want %q", got.Algorithm, signing.Algorithm)
	}
	if _, err := signing.ParsePublicKeyBase64(got.PublicKey); err != nil {
		t.Fatalf("the published key is unusable: %v", err)
	}
	if signing.KeyID(f.signer.PublicKeyDER()) != got.KeyID {
		t.Error("keyId does not match the published key")
	}
}

func TestHealthAndReadiness(t *testing.T) {
	f := newFixture(t, 100)

	if rec := f.get(t, "/healthz"); rec.Code != http.StatusOK {
		t.Errorf("healthz status = %d", rec.Code)
	}
	if rec := f.get(t, "/readyz"); rec.Code != http.StatusOK {
		t.Errorf("readyz status = %d", rec.Code)
	}
}

func TestRateLimitRejectsBurstsAndSetsRetryAfter(t *testing.T) {
	f := newFixture(t, 2)
	f.seed(t, sampleInput())

	for i := range 2 {
		if rec := f.get(t, "/v1/services/game-launcher-api"); rec.Code != http.StatusOK {
			t.Fatalf("request %d status = %d", i+1, rec.Code)
		}
	}
	rec := f.get(t, "/v1/services/game-launcher-api")
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", rec.Code)
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Error("missing Retry-After header")
	}
}

func TestBrowsersOnOtherSitesCanReadEveryAnswer(t *testing.T) {
	f := newFixture(t, 1)
	f.seed(t, sampleInput())

	for _, want := range []int{http.StatusOK, http.StatusTooManyRequests} {
		rec := f.get(t, "/v1/services/game-launcher-api")
		if rec.Code != want {
			t.Fatalf("status = %d, want %d", rec.Code, want)
		}
		if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "*" {
			t.Errorf("status %d: Access-Control-Allow-Origin = %q, want *", want, got)
		}
	}
}

func TestHealthIsNotRateLimited(t *testing.T) {
	f := newFixture(t, 1)
	for i := range 5 {
		if rec := f.get(t, "/healthz"); rec.Code != http.StatusOK {
			t.Fatalf("healthz %d status = %d, probes must never be throttled", i+1, rec.Code)
		}
	}
}

func TestUnknownEndpointReturnsJSON(t *testing.T) {
	f := newFixture(t, 100)
	rec := f.get(t, "/admin/api/services")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404: the admin surface must not exist on the public port", rec.Code)
	}
	if code := errorCode(t, rec.Body.Bytes()); code != "not_found" {
		t.Errorf("error code = %q", code)
	}
}

func errorCode(t *testing.T, body []byte) string {
	t.Helper()
	var e struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(body, &e); err != nil {
		t.Fatalf("unmarshal error body: %v (%s)", err, body)
	}
	return e.Error
}
