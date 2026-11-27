// Package middleware holds HTTP middleware: security headers, logging,
// session authentication and server-side RBAC enforcement.
package middleware

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/alexedwards/scs/v2"
	chimw "github.com/go-chi/chi/v5/middleware"
	"github.com/google/uuid"
	"github.com/gorilla/csrf"

	"task-tracker/internal/audit"
	"task-tracker/internal/rbac"
)

const (
	SessionUserID = "user_id"
	SessionEpoch  = "epoch"
)

func SecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy",
			"default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "+
				"object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		next.ServeHTTP(w, r)
	})
}

// ClientIP puts the remote IP (port stripped) into the context for audit logs.
// Run after chi's RealIP when TRUST_PROXY_HEADERS is on.
func ClientIP(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := r.RemoteAddr
		if host, _, err := net.SplitHostPort(ip); err == nil {
			ip = host
		}
		next.ServeHTTP(w, r.WithContext(audit.WithIP(r.Context(), ip)))
	})
}

// PlaintextCSRF tells gorilla/csrf the request is plain HTTP so its strict
// HTTPS Referer checks do not reject internal-LAN deployments.
func PlaintextCSRF(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, csrf.PlaintextHTTPRequest(r))
	})
}

func BodyLimit(n int64) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.Body = http.MaxBytesReader(w, r.Body, n)
			next.ServeHTTP(w, r)
		})
	}
}

// RequestLog logs one structured line per request. Query strings are omitted
// so search terms and tokens never reach the log.
func RequestLog(log *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			ww := chimw.NewWrapResponseWriter(w, r.ProtoMajor)
			next.ServeHTTP(ww, r)
			level := slog.LevelInfo
			switch {
			case ww.Status() >= 500:
				level = slog.LevelError
			case ww.Status() >= 400:
				level = slog.LevelWarn
			case strings.HasPrefix(r.URL.Path, "/static/") || r.URL.Path == "/health":
				level = slog.LevelDebug // asset and probe noise
			}
			log.LogAttrs(r.Context(), level, r.Method+" "+r.URL.Path,
				slog.Int("status", ww.Status()), slog.Duration("took", time.Since(start).Round(100*time.Microsecond)),
				slog.String("ip", r.RemoteAddr))
		})
	}
}

// ---- authentication / authorization --------------------------------------

type ctxKey struct{}

func PrincipalFrom(ctx context.Context) *rbac.Principal {
	p, _ := ctx.Value(ctxKey{}).(*rbac.Principal)
	return p
}

func WithPrincipal(ctx context.Context, p *rbac.Principal) context.Context {
	return context.WithValue(ctx, ctxKey{}, p)
}

type Loader func(ctx context.Context, id uuid.UUID) (*rbac.Principal, error)

// Authenticate resolves the session to a Principal. Sessions for unknown or
// inactive users, or from before a password reset (stale epoch), are destroyed.
func Authenticate(sm *scs.SessionManager, load Loader, log *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx := r.Context()
			raw := sm.GetString(ctx, SessionUserID)
			if raw == "" {
				next.ServeHTTP(w, r)
				return
			}
			var p *rbac.Principal
			id, err := uuid.Parse(raw)
			if err == nil {
				p, err = load(ctx, id)
				if err != nil && !errors.Is(err, rbac.ErrNotFound) {
					log.Error("load principal", "err", err)
					http.Error(w, "Internal Server Error", http.StatusInternalServerError)
					return
				}
			}
			if err != nil || !p.Active || p.SessionEpoch != sm.GetInt(ctx, SessionEpoch) {
				_ = sm.Destroy(ctx)
				next.ServeHTTP(w, r)
				return
			}
			next.ServeHTTP(w, r.WithContext(WithPrincipal(ctx, p)))
		})
	}
}

func isHTMX(r *http.Request) bool { return r.Header.Get("HX-Request") == "true" }

func redirect(w http.ResponseWriter, r *http.Request, to string) {
	if isHTMX(r) {
		w.Header().Set("HX-Redirect", to)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	http.Redirect(w, r, to, http.StatusSeeOther)
}

func RequireLogin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if PrincipalFrom(r.Context()) == nil {
			redirect(w, r, "/login")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// RequirePasswordCurrent sends users flagged must_change_password to the change form.
func RequirePasswordCurrent(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p := PrincipalFrom(r.Context()); p != nil && p.MustChangePassword {
			redirect(w, r, "/account/password")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// RequirePerm allows the request only if the principal holds every listed permission.
func RequirePerm(codes ...string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p := PrincipalFrom(r.Context())
			if p == nil {
				redirect(w, r, "/login")
				return
			}
			for _, c := range codes {
				if !p.Can(c) {
					if isHTMX(r) {
						w.Header().Set("HX-Trigger", `{"showMessage":"You do not have permission to do that."}`)
					}
					http.Error(w, "Forbidden", http.StatusForbidden)
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}
