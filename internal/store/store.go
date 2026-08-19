// Package store persists the service records in SQLite and owns the rules
// about what a valid record is.
package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite" // pure-Go driver: the binary stays static, no cgo
)

//go:embed migrations/*.sql
var migrationFS embed.FS

// ErrNotFound is returned when no record matches the requested key.
var ErrNotFound = errors.New("service not found")

// ErrConflict is returned when a record with the same key and environment
// already exists.
var ErrConflict = errors.New("service already exists")

// Service is a registered endpoint.
type Service struct {
	Key         string    `json:"key"`
	Environment string    `json:"environment"`
	DisplayName string    `json:"displayName"`
	BaseURL     string    `json:"baseUrl"`
	Enabled     bool      `json:"enabled"`
	CreatedAt   time.Time `json:"createdAt"`
	UpdatedAt   time.Time `json:"updatedAt"`
}

// Input carries the fields an admin can set on a record.
type Input struct {
	Key         string
	Environment string
	DisplayName string
	BaseURL     string
	Enabled     bool
}

// Normalize validates every field and returns the canonical form. Both create
// and update go through it, so the two paths cannot drift apart.
func (in Input) Normalize() (Input, error) {
	out := in
	out.Key = strings.TrimSpace(strings.ToLower(in.Key))
	if err := ValidateKey(out.Key); err != nil {
		return Input{}, err
	}
	env, err := ValidateEnvironment(in.Environment)
	if err != nil {
		return Input{}, err
	}
	out.Environment = env
	name, err := ValidateDisplayName(in.DisplayName)
	if err != nil {
		return Input{}, err
	}
	out.DisplayName = name
	baseURL, err := NormalizeBaseURL(in.BaseURL)
	if err != nil {
		return Input{}, err
	}
	out.BaseURL = baseURL
	return out, nil
}

// Store is the SQLite-backed repository of service records.
type Store struct {
	db  *sql.DB
	now func() time.Time
}

// Open opens (creating it if needed) the database at path and applies every
// pending migration.
func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", dsn(path))
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	// SQLite takes a write lock on the whole file; a single connection keeps
	// the handful of writes this service performs strictly serialised and
	// removes any chance of SQLITE_BUSY.
	db.SetMaxOpenConns(1)

	s := &Store{db: db, now: func() time.Time { return time.Now().UTC() }}
	if err := s.migrate(context.Background()); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func dsn(path string) string {
	q := url.Values{}
	q.Add("_pragma", "journal_mode(WAL)")
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "foreign_keys(1)")
	return "file:" + path + "?" + q.Encode()
}

// Close releases the database handle.
func (s *Store) Close() error { return s.db.Close() }

// Ping checks that the database still answers, for the readiness probe.
func (s *Store) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

func (s *Store) migrate(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx,
		`CREATE TABLE IF NOT EXISTS schema_migrations (
			version    INTEGER PRIMARY KEY,
			applied_at TEXT NOT NULL
		)`); err != nil {
		return fmt.Errorf("create schema_migrations: %w", err)
	}

	entries, err := fs.Glob(migrationFS, "migrations/*.sql")
	if err != nil {
		return fmt.Errorf("list migrations: %w", err)
	}
	sort.Strings(entries)

	for _, name := range entries {
		version, err := migrationVersion(name)
		if err != nil {
			return err
		}
		var applied int
		if err := s.db.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM schema_migrations WHERE version = ?`, version).Scan(&applied); err != nil {
			return fmt.Errorf("check migration %d: %w", version, err)
		}
		if applied > 0 {
			continue
		}
		body, err := migrationFS.ReadFile(name)
		if err != nil {
			return fmt.Errorf("read %s: %w", name, err)
		}
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("begin migration %d: %w", version, err)
		}
		if _, err := tx.ExecContext(ctx, string(body)); err != nil {
			tx.Rollback()
			return fmt.Errorf("apply %s: %w", name, err)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)`,
			version, s.now().Format(time.RFC3339Nano)); err != nil {
			tx.Rollback()
			return fmt.Errorf("record migration %d: %w", version, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit migration %d: %w", version, err)
		}
	}
	return nil
}

func migrationVersion(name string) (int, error) {
	base := strings.TrimPrefix(name, "migrations/")
	prefix, _, ok := strings.Cut(base, "_")
	if !ok {
		return 0, fmt.Errorf("migration %q must be named NNNN_description.sql", name)
	}
	version, err := strconv.Atoi(prefix)
	if err != nil {
		return 0, fmt.Errorf("migration %q has a non-numeric version", name)
	}
	return version, nil
}

const selectColumns = `key, environment, display_name, base_url, enabled, created_at, updated_at`

// Get returns a record whether or not it is enabled. The admin panel uses it.
func (s *Store) Get(ctx context.Context, key, environment string) (Service, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT `+selectColumns+` FROM services WHERE key = ? AND environment = ?`,
		key, environment)
	return scanService(row)
}

// GetEnabled returns a record only when it is enabled. The public API uses it,
// so a disabled record is indistinguishable from a missing one.
func (s *Store) GetEnabled(ctx context.Context, key, environment string) (Service, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT `+selectColumns+` FROM services WHERE key = ? AND environment = ? AND enabled = 1`,
		key, environment)
	return scanService(row)
}

// List returns every record, ordered by key then environment.
func (s *Store) List(ctx context.Context) ([]Service, error) {
	return s.list(ctx, `SELECT `+selectColumns+` FROM services ORDER BY key, environment`)
}

// ListEnabled returns only the enabled records.
func (s *Store) ListEnabled(ctx context.Context) ([]Service, error) {
	return s.list(ctx, `SELECT `+selectColumns+` FROM services WHERE enabled = 1 ORDER BY key, environment`)
}

func (s *Store) list(ctx context.Context, query string) ([]Service, error) {
	rows, err := s.db.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("list services: %w", err)
	}
	defer rows.Close()

	out := []Service{}
	for rows.Next() {
		svc, err := scanService(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, svc)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list services: %w", err)
	}
	return out, nil
}

// Create inserts a new record.
func (s *Store) Create(ctx context.Context, in Input) (Service, error) {
	norm, err := in.Normalize()
	if err != nil {
		return Service{}, err
	}
	now := s.now()
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO services (key, environment, display_name, base_url, enabled, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		norm.Key, norm.Environment, norm.DisplayName, norm.BaseURL, boolToInt(norm.Enabled),
		formatTime(now), formatTime(now))
	if err != nil {
		if isUniqueViolation(err) {
			return Service{}, ErrConflict
		}
		return Service{}, fmt.Errorf("insert service: %w", err)
	}
	return s.Get(ctx, norm.Key, norm.Environment)
}

// Update replaces the mutable fields of an existing record. The key and the
// environment identify the record and cannot be changed: a rename is a delete
// plus a create, which keeps clients from silently following a moved record.
func (s *Store) Update(ctx context.Context, key, environment string, in Input) (Service, error) {
	in.Key = key
	in.Environment = environment
	norm, err := in.Normalize()
	if err != nil {
		return Service{}, err
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE services SET display_name = ?, base_url = ?, enabled = ?, updated_at = ?
		 WHERE key = ? AND environment = ?`,
		norm.DisplayName, norm.BaseURL, boolToInt(norm.Enabled), formatTime(s.now()),
		norm.Key, norm.Environment)
	if err != nil {
		return Service{}, fmt.Errorf("update service: %w", err)
	}
	if affected, _ := res.RowsAffected(); affected == 0 {
		return Service{}, ErrNotFound
	}
	return s.Get(ctx, norm.Key, norm.Environment)
}

// Delete removes a record.
func (s *Store) Delete(ctx context.Context, key, environment string) error {
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM services WHERE key = ? AND environment = ?`, key, environment)
	if err != nil {
		return fmt.Errorf("delete service: %w", err)
	}
	if affected, _ := res.RowsAffected(); affected == 0 {
		return ErrNotFound
	}
	return nil
}

type scanner interface {
	Scan(dest ...any) error
}

func scanService(row scanner) (Service, error) {
	var (
		svc       Service
		enabled   int
		createdAt string
		updatedAt string
	)
	err := row.Scan(&svc.Key, &svc.Environment, &svc.DisplayName, &svc.BaseURL,
		&enabled, &createdAt, &updatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Service{}, ErrNotFound
	}
	if err != nil {
		return Service{}, fmt.Errorf("scan service: %w", err)
	}
	svc.Enabled = enabled != 0
	if svc.CreatedAt, err = parseTime(createdAt); err != nil {
		return Service{}, err
	}
	if svc.UpdatedAt, err = parseTime(updatedAt); err != nil {
		return Service{}, err
	}
	return svc, nil
}

func formatTime(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

func parseTime(raw string) (time.Time, error) {
	t, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return time.Time{}, fmt.Errorf("parse timestamp %q: %w", raw, err)
	}
	return t.UTC(), nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func isUniqueViolation(err error) bool {
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unique constraint") || strings.Contains(msg, "constraint failed")
}
