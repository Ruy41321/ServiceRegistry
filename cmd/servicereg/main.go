// Command servicereg is the Service Registry: a small backend whose only job
// is to answer the question "where does service X live right now?", plus the
// admin panel used to keep those answers up to date.
package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Ruy41321/ServiceRegistry/internal/adminapi"
	"github.com/Ruy41321/ServiceRegistry/internal/auth"
	"github.com/Ruy41321/ServiceRegistry/internal/config"
	"github.com/Ruy41321/ServiceRegistry/internal/publicapi"
	"github.com/Ruy41321/ServiceRegistry/internal/signing"
	"github.com/Ruy41321/ServiceRegistry/internal/store"
	"golang.org/x/term"
)

const usage = `servicereg - service endpoint registry

Usage:
  servicereg serve         Start the public API and the admin panel (default)
  servicereg keygen        Generate a signing key pair
  servicereg hashpw        Hash a password for ADMIN_PASSWORD_HASH
  servicereg healthcheck   Probe the local health endpoint (used by Docker)
`

func main() {
	command := "serve"
	if len(os.Args) > 1 {
		command = os.Args[1]
	}

	var err error
	switch command {
	case "serve":
		err = serve()
	case "keygen":
		err = keygen()
	case "hashpw":
		err = hashpw()
	case "healthcheck":
		err = healthcheck()
	case "help", "-h", "--help":
		fmt.Print(usage)
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", command, usage)
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func serve() error {
	cfg, err := config.Load(config.OSSource())
	if err != nil {
		return err
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: cfg.LogLevel}))
	slog.SetDefault(logger)

	signer, err := signing.NewSigner(cfg.SigningKeyDER)
	if err != nil {
		return err
	}
	db, err := store.Open(cfg.DBPath)
	if err != nil {
		return err
	}
	defer db.Close()

	public := &http.Server{
		Addr: cfg.PublicAddr(),
		Handler: publicapi.New(publicapi.Options{
			Store:          db,
			Signer:         signer,
			RateLimitRPM:   cfg.RateLimitRPM,
			TrustedProxies: cfg.TrustedProxies,
			Logger:         logger.With("surface", "public"),
		}).Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	admin := &http.Server{
		Addr: cfg.AdminAddr(),
		Handler: adminapi.New(adminapi.Options{
			Store:          db,
			Signer:         signer,
			Username:       cfg.AdminUsername,
			PasswordHash:   cfg.AdminPasswordHash,
			Tokens:         auth.NewTokenIssuer(cfg.JWTSecret, cfg.TokenTTL),
			LoginAttempts:  cfg.LoginAttempts,
			LoginWindow:    cfg.LoginWindow,
			TrustedProxies: cfg.TrustedProxies,
			Logger:         logger.With("surface", "admin"),
		}).Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	if cfg.AdminAllowPublicBind {
		logger.Warn("the admin surface is bound to a non-loopback address; "+
			"it must be published on the host loopback only (127.0.0.1:PORT:9090) "+
			"or reached through an SSH tunnel",
			"adminBind", cfg.AdminBind)
	}

	logger.Info("service registry starting",
		"publicAddr", public.Addr,
		"adminAddr", admin.Addr,
		"database", cfg.DBPath,
		"keyId", signer.KeyID())

	failed := make(chan error, 2)
	go listen(public, "public", failed)
	go listen(admin, "admin", failed)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
		logger.Info("shutting down")
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	adminErr := admin.Shutdown(shutdownCtx)
	publicErr := public.Shutdown(shutdownCtx)
	return errors.Join(adminErr, publicErr)
}

func listen(srv *http.Server, name string, failed chan<- error) {
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		failed <- fmt.Errorf("%s listener: %w", name, err)
	}
}

func keygen() error {
	private, err := signing.GeneratePrivateKey()
	if err != nil {
		return err
	}
	signer, err := signing.NewSigner(private)
	if err != nil {
		return err
	}

	fmt.Println("# Private key (PKCS#8 DER, base64) - put it in .env, never share it:")
	fmt.Printf("REGISTRY_SIGNING_KEY=%s\n\n", base64.StdEncoding.EncodeToString(private))
	fmt.Println("# Public key (SubjectPublicKeyInfo DER, base64) - compile it into the launcher:")
	fmt.Printf("%s\n", signer.PublicKeyBase64())
	fmt.Printf("# Key id: %s\n", signer.KeyID())
	fmt.Printf("# Algorithm: %s\n", signing.Algorithm)
	return nil
}

func hashpw() error {
	password, err := readPassword()
	if err != nil {
		return err
	}
	hash, err := auth.HashPassword(password)
	if err != nil {
		return err
	}
	fmt.Println()
	fmt.Println("# Put this in .env (quote it: it contains $ characters):")
	fmt.Printf("ADMIN_PASSWORD_HASH='%s'\n", hash)
	return nil
}

// readPassword takes the password from the terminal without echoing it, and
// falls back to a plain stdin read when there is no terminal (a pipe).
func readPassword() (string, error) {
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		fmt.Fprint(os.Stderr, "Password: ")
		raw, err := term.ReadPassword(fd)
		if err != nil {
			return "", fmt.Errorf("read password: %w", err)
		}
		return string(raw), nil
	}

	reader := bufio.NewReader(os.Stdin)
	line, err := reader.ReadString('\n')
	if err != nil && line == "" {
		return "", fmt.Errorf("read password from stdin: %w", err)
	}
	// Windows PowerShell prefixes a UTF-8 BOM when it pipes into a native
	// command, and hashing an invisible character produces a password nobody
	// can ever type.
	line = strings.TrimPrefix(line, "\ufeff")
	return strings.TrimRight(line, "\r\n"), nil
}

// healthcheck probes the public health endpoint. It exists because the runtime
// image has no shell and no curl, so Docker needs the binary itself to report
// whether the service is alive.
func healthcheck() error {
	port := os.Getenv("PUBLIC_PORT")
	if port == "" {
		port = "8080"
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://127.0.0.1:" + port + "/healthz")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("health endpoint returned %s", resp.Status)
	}
	return nil
}
