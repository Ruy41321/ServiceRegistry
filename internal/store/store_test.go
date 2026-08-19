package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
)

// newTestStore opens a throwaway database in the test's temporary directory,
// migrated from scratch and dropped when the test ends.
func newTestStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "registry.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func sampleInput() Input {
	return Input{
		Key:         "game-launcher-api",
		Environment: "production",
		DisplayName: "Game Launcher API",
		BaseURL:     "https://api.example.com/api/v1/",
		Enabled:     true,
	}
}

func TestOpenIsIdempotent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "registry.db")
	first, err := Open(path)
	if err != nil {
		t.Fatalf("first Open: %v", err)
	}
	if _, err := first.Create(context.Background(), sampleInput()); err != nil {
		t.Fatalf("Create: %v", err)
	}
	first.Close()

	second, err := Open(path)
	if err != nil {
		t.Fatalf("second Open: %v", err)
	}
	defer second.Close()

	if _, err := second.Get(context.Background(), "game-launcher-api", "production"); err != nil {
		t.Fatalf("record did not survive reopening: %v", err)
	}
}

func TestCreateGetRoundTrip(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	created, err := s.Create(ctx, sampleInput())
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if created.BaseURL != "https://api.example.com/api/v1/" {
		t.Errorf("BaseURL = %q", created.BaseURL)
	}
	if created.CreatedAt.IsZero() || created.UpdatedAt.IsZero() {
		t.Error("timestamps were not set")
	}

	got, err := s.Get(ctx, "game-launcher-api", "production")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got != created {
		t.Errorf("Get = %+v, want %+v", got, created)
	}
}

func TestCreateRejectsDuplicate(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	if _, err := s.Create(ctx, sampleInput()); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, err := s.Create(ctx, sampleInput()); !errors.Is(err, ErrConflict) {
		t.Fatalf("second Create error = %v, want ErrConflict", err)
	}
}

func TestSameKeyInDifferentEnvironmentsCoexist(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	prod := sampleInput()
	staging := sampleInput()
	staging.Environment = "staging"
	staging.BaseURL = "https://staging.example.com/api/v1/"

	if _, err := s.Create(ctx, prod); err != nil {
		t.Fatalf("Create production: %v", err)
	}
	if _, err := s.Create(ctx, staging); err != nil {
		t.Fatalf("Create staging: %v", err)
	}

	got, err := s.Get(ctx, "game-launcher-api", "staging")
	if err != nil {
		t.Fatalf("Get staging: %v", err)
	}
	if got.BaseURL != "https://staging.example.com/api/v1/" {
		t.Errorf("staging BaseURL = %q", got.BaseURL)
	}
}

func TestUpdateChangesAddressAndTimestamp(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	created, err := s.Create(ctx, sampleInput())
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	in := sampleInput()
	in.BaseURL = "https://203.0.113.10:8443/api/v1/"
	updated, err := s.Update(ctx, "game-launcher-api", "production", in)
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if updated.BaseURL != "https://203.0.113.10:8443/api/v1/" {
		t.Errorf("BaseURL = %q", updated.BaseURL)
	}
	if !updated.UpdatedAt.After(created.UpdatedAt) {
		t.Errorf("UpdatedAt did not advance: %s then %s", created.UpdatedAt, updated.UpdatedAt)
	}
	if !updated.CreatedAt.Equal(created.CreatedAt) {
		t.Error("CreatedAt changed on update")
	}
}

func TestUpdateAndDeleteReportMissingRecords(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	if _, err := s.Update(ctx, "nope", "production", sampleInput()); !errors.Is(err, ErrNotFound) {
		t.Errorf("Update error = %v, want ErrNotFound", err)
	}
	if err := s.Delete(ctx, "nope", "production"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Delete error = %v, want ErrNotFound", err)
	}
	if _, err := s.Get(ctx, "nope", "production"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Get error = %v, want ErrNotFound", err)
	}
}

func TestDeleteRemovesRecord(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	if _, err := s.Create(ctx, sampleInput()); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := s.Delete(ctx, "game-launcher-api", "production"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := s.Get(ctx, "game-launcher-api", "production"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Get after delete = %v, want ErrNotFound", err)
	}
}

func TestDisabledRecordsAreInvisibleToThePublicPath(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	in := sampleInput()
	in.Enabled = false
	if _, err := s.Create(ctx, in); err != nil {
		t.Fatalf("Create: %v", err)
	}

	if _, err := s.GetEnabled(ctx, "game-launcher-api", "production"); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetEnabled error = %v, want ErrNotFound", err)
	}
	if _, err := s.Get(ctx, "game-launcher-api", "production"); err != nil {
		t.Errorf("Get should still see a disabled record: %v", err)
	}

	enabled, err := s.ListEnabled(ctx)
	if err != nil {
		t.Fatalf("ListEnabled: %v", err)
	}
	if len(enabled) != 0 {
		t.Errorf("ListEnabled returned %d records, want 0", len(enabled))
	}
	all, err := s.List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(all) != 1 {
		t.Errorf("List returned %d records, want 1", len(all))
	}
}

func TestListIsOrderedByKeyThenEnvironment(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	for _, in := range []Input{
		{Key: "zeta", Environment: "production", DisplayName: "Z", BaseURL: "https://z.example.com/", Enabled: true},
		{Key: "alpha", Environment: "staging", DisplayName: "A staging", BaseURL: "https://a-stg.example.com/", Enabled: true},
		{Key: "alpha", Environment: "production", DisplayName: "A", BaseURL: "https://a.example.com/", Enabled: true},
	} {
		if _, err := s.Create(ctx, in); err != nil {
			t.Fatalf("Create %s/%s: %v", in.Key, in.Environment, err)
		}
	}

	got, err := s.List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	want := []string{"alpha/production", "alpha/staging", "zeta/production"}
	for i, svc := range got {
		if key := svc.Key + "/" + svc.Environment; key != want[i] {
			t.Errorf("record %d = %s, want %s", i, key, want[i])
		}
	}
}

func TestCreateRejectsInvalidInput(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	tests := []struct {
		name  string
		input func(Input) Input
		field string
	}{
		{"empty key", func(in Input) Input { in.Key = ""; return in }, "key"},
		{"uppercase and spaces in key", func(in Input) Input { in.Key = "Game Launcher"; return in }, "key"},
		{"key too long", func(in Input) Input { in.Key = string(make([]byte, 0, 0)) + longKey(); return in }, "key"},
		{"unknown environment", func(in Input) Input { in.Environment = "qa"; return in }, "environment"},
		{"empty display name", func(in Input) Input { in.DisplayName = "   "; return in }, "displayName"},
		{"relative url", func(in Input) Input { in.BaseURL = "/api/v1/"; return in }, "baseUrl"},
		{"javascript scheme", func(in Input) Input { in.BaseURL = "javascript:alert(1)"; return in }, "baseUrl"},
		{"ftp scheme", func(in Input) Input { in.BaseURL = "ftp://example.com/"; return in }, "baseUrl"},
		{"missing host", func(in Input) Input { in.BaseURL = "https:///api/"; return in }, "baseUrl"},
		{"credentials in url", func(in Input) Input { in.BaseURL = "https://user:pw@example.com/"; return in }, "baseUrl"},
		{"query string", func(in Input) Input { in.BaseURL = "https://example.com/api?token=1"; return in }, "baseUrl"},
		{"fragment", func(in Input) Input { in.BaseURL = "https://example.com/api#x"; return in }, "baseUrl"},
		{"empty url", func(in Input) Input { in.BaseURL = ""; return in }, "baseUrl"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := s.Create(ctx, tc.input(sampleInput()))
			var ve *ValidationError
			if !errors.As(err, &ve) {
				t.Fatalf("error = %v, want a ValidationError", err)
			}
			if ve.Field != tc.field {
				t.Errorf("field = %q, want %q", ve.Field, tc.field)
			}
		})
	}
}

func longKey() string {
	k := make([]byte, 65)
	for i := range k {
		k[i] = 'a'
	}
	return string(k)
}

func TestNormalizeCleansUpInput(t *testing.T) {
	in := Input{
		Key:         "  Game-Launcher-API  ",
		Environment: "",
		DisplayName: "  Game Launcher API  ",
		BaseURL:     "  HTTPS://API.Example.com:8443/api/v1  ",
		Enabled:     true,
	}
	got, err := in.Normalize()
	if err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	if got.Key != "game-launcher-api" {
		t.Errorf("Key = %q", got.Key)
	}
	if got.Environment != DefaultEnvironment {
		t.Errorf("Environment = %q, want %q", got.Environment, DefaultEnvironment)
	}
	if got.DisplayName != "Game Launcher API" {
		t.Errorf("DisplayName = %q", got.DisplayName)
	}
	if got.BaseURL != "https://api.example.com:8443/api/v1/" {
		t.Errorf("BaseURL = %q", got.BaseURL)
	}
}

func TestNormalizeBaseURLAcceptsBareHostAndIP(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"http://192.0.2.10:8080", "http://192.0.2.10:8080/"},
		{"https://registry.example.com", "https://registry.example.com/"},
		{"http://localhost:8080/api/v1/", "http://localhost:8080/api/v1/"},
	} {
		got, err := NormalizeBaseURL(tc.in)
		if err != nil {
			t.Fatalf("NormalizeBaseURL(%q): %v", tc.in, err)
		}
		if got != tc.want {
			t.Errorf("NormalizeBaseURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
