// Command server runs the task tracker: migrate, seed, then serve HTTP.
package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/alexedwards/scs/pgxstore"
	"github.com/alexedwards/scs/v2"
	"github.com/lmittmann/tint"

	"task-tracker/internal/auth"
	"task-tracker/internal/config"
	"task-tracker/internal/db"
	"task-tracker/internal/rbac"
	"task-tracker/internal/server"
	"task-tracker/internal/tasks"
)

func main() {
	envFile := flag.String("env", ".env", "path to the .env file")
	migrateOnly := flag.Bool("migrate", false, "run migrations and seed, then exit")
	flag.Parse()

	if err := run(*envFile, *migrateOnly); err != nil {
		slog.Error("fatal", "err", err)
		os.Exit(1)
	}
}

// redact keeps secrets out of logs even if someone logs them by mistake.
func redact(_ []string, a slog.Attr) slog.Attr {
	k := strings.ToLower(a.Key)
	for _, s := range []string{"password", "token", "csrf", "secret", "session", "cookie", "authorization"} {
		if strings.Contains(k, s) {
			return slog.String(a.Key, "[REDACTED]")
		}
	}
	return a
}

// newLogger returns compact human-readable lines ("text", colored on a terminal)
// or JSON for log shippers. Both redact secrets.
func newLogger(format string, level slog.Level) *slog.Logger {
	if format == "json" {
		return slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: level, ReplaceAttr: redact}))
	}
	fi, err := os.Stdout.Stat()
	isTerm := err == nil && fi.Mode()&os.ModeCharDevice != 0
	return slog.New(tint.NewHandler(os.Stdout, &tint.Options{
		Level: level, TimeFormat: "2006-01-02 15:04:05", NoColor: !isTerm, ReplaceAttr: redact,
	}))
}

func run(envFile string, migrateOnly bool) error {
	cfg, csrfKey, err := config.Load(envFile)
	if err != nil {
		return err
	}
	var level slog.Level
	_ = level.UnmarshalText([]byte(cfg.LogLevel))
	log := newLogger(cfg.LogFormat, level)
	slog.SetDefault(log)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	pool, err := db.Connect(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()

	if err := db.Migrate(ctx, pool); err != nil {
		return err
	}
	if err := rbac.Seed(ctx, pool, rbac.AdminSeed{
		Username: cfg.AdminUsername, FullName: cfg.AdminFullName, Password: cfg.AdminPassword,
		MinLength: cfg.PasswordMinLength, MustChange: cfg.ForcePasswordChange,
	}); err != nil {
		return err
	}
	log.Info("database ready")
	if migrateOnly {
		return nil
	}

	sm := scs.New()
	sm.Store = pgxstore.New(pool)
	sm.Lifetime = cfg.SessionLifetime
	sm.IdleTimeout = cfg.SessionIdle
	sm.Cookie.Name = "tt_session"
	sm.Cookie.HttpOnly = true
	sm.Cookie.Secure = cfg.CookieSecure
	sm.Cookie.SameSite = http.SameSiteStrictMode

	view, err := server.NewView()
	if err != nil {
		return err
	}
	srv := &server.Server{
		Cfg: cfg, CSRFKey: csrfKey, Log: log, Pool: pool, Sessions: sm, View: view, Validate: server.NewValidator(),
		Auth:  &auth.Service{Pool: pool, MaxAttempts: cfg.LoginMaxAttempts, Lockout: cfg.LockoutDuration, MinLength: cfg.PasswordMinLength},
		RBAC:  &rbac.Store{Pool: pool, MinLength: cfg.PasswordMinLength, ForceChange: cfg.ForcePasswordChange},
		Tasks: &tasks.Store{Pool: pool},
	}
	httpSrv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           srv.Routes(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Info("listening", "addr", cfg.Addr, "https_only", cfg.CookieSecure)
		errCh <- httpSrv.ListenAndServe()
	}()
	select {
	case err := <-errCh:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
		log.Info("shutting down")
	}
	shutCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return httpSrv.Shutdown(shutCtx)
}
