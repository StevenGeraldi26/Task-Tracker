// Package server wires routes, middleware and HTTP handlers.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"regexp"
	"time"

	"github.com/alexedwards/scs/v2"
	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"
	"github.com/go-chi/httprate"
	"github.com/go-playground/validator/v10"
	"github.com/google/uuid"
	"github.com/gorilla/csrf"
	"github.com/jackc/pgx/v5/pgxpool"

	"task-tracker/internal/auth"
	"task-tracker/internal/config"
	"task-tracker/internal/middleware"
	"task-tracker/internal/rbac"
	"task-tracker/internal/tasks"
	"task-tracker/web"
)

type Server struct {
	Cfg      config.Config
	CSRFKey  []byte
	Log      *slog.Logger
	Pool     *pgxpool.Pool
	Sessions *scs.SessionManager
	Auth     *auth.Service
	RBAC     *rbac.Store
	Tasks    *tasks.Store
	View     *Renderer
	Validate *validator.Validate
}

var usernameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{2,31}$`)

// NewValidator returns a validator with the custom "username" rule.
func NewValidator() *validator.Validate {
	v := validator.New(validator.WithRequiredStructEnabled())
	_ = v.RegisterValidation("username", func(fl validator.FieldLevel) bool {
		return usernameRe.MatchString(fl.Field().String())
	})
	return v
}

func NewView() (*Renderer, error) { return NewRenderer(web.FS) }

func (s *Server) Routes() http.Handler {
	r := chi.NewRouter()
	if s.Cfg.TrustProxyHeaders {
		r.Use(chimw.RealIP)
	}
	r.Use(chimw.RequestID, middleware.ClientIP, middleware.RequestLog(s.Log), chimw.Recoverer,
		middleware.SecurityHeaders, middleware.BodyLimit(1<<20))

	static, _ := fs.Sub(web.FS, "static")
	r.Handle("/static/*", http.StripPrefix("/static/", cacheStatic(http.FileServerFS(static))))
	r.Get("/health", s.health)

	// Everything below carries a session and CSRF protection.
	r.Group(func(r chi.Router) {
		if !s.Cfg.CookieSecure {
			r.Use(middleware.PlaintextCSRF)
		}
		r.Use(s.Sessions.LoadAndSave,
			csrf.Protect(s.CSRFKey,
				csrf.Secure(s.Cfg.CookieSecure), csrf.HttpOnly(true), csrf.Path("/"),
				csrf.SameSite(csrf.SameSiteStrictMode), csrf.CookieName("tt_csrf"),
				csrf.ErrorHandler(http.HandlerFunc(s.csrfFailed))),
			middleware.Authenticate(s.Sessions, func(ctx context.Context, id uuid.UUID) (*rbac.Principal, error) {
				return rbac.LoadPrincipal(ctx, s.Pool, id)
			}, s.Log))

		r.Get("/login", s.loginForm)
		r.With(httprate.Limit(s.Cfg.LoginRatePerMinute, time.Minute,
			httprate.WithKeyFuncs(httprate.KeyByIP), httprate.WithLimitHandler(s.loginRateLimited))).
			Post("/login", s.loginSubmit)

		r.Group(func(r chi.Router) {
			r.Use(middleware.RequireLogin)
			r.Post("/logout", s.logout)
			r.Get("/account/password", s.passwordForm)
			r.Post("/account/password", s.passwordSubmit)

			r.Group(func(r chi.Router) {
				r.Use(middleware.RequirePasswordCurrent)
				perm := middleware.RequirePerm

				r.With(perm(rbac.TasksRead)).Get("/", s.dashboard)
				r.With(perm(rbac.TasksRead)).Get("/tasks", s.taskList)
				r.With(perm(rbac.TasksRead)).Get("/board", s.board)
				r.With(perm(rbac.TasksCreate)).Get("/tasks/new", s.taskNewForm)
				r.With(perm(rbac.TasksCreate)).Post("/tasks", s.taskCreate)
				r.With(perm(rbac.TasksRead)).Get("/tasks/{id}", s.taskDetail)
				r.With(perm(rbac.TasksUpdate)).Get("/tasks/{id}/edit", s.taskEditForm)
				r.With(perm(rbac.TasksUpdate)).Post("/tasks/{id}", s.taskUpdate)
				r.With(perm(rbac.TasksUpdate)).Post("/tasks/{id}/status", s.taskStatus)
				r.With(perm(rbac.TasksDelete)).Post("/tasks/{id}/delete", s.taskArchive)
				r.With(perm(rbac.TasksComment)).Post("/tasks/{id}/comments", s.taskComment)
				r.With(perm(rbac.TasksComment)).Get("/mentions", s.mentions)

				r.Get("/notifications", s.notifications) // own notifications only
				r.Post("/notifications/clear", s.notificationsClear)
				r.With(perm(rbac.TasksRead)).Post("/notifications/{id}/open", s.notificationOpen)

				r.With(perm(rbac.ProjectsManage)).Get("/projects", s.projects)
				r.With(perm(rbac.ProjectsManage)).Post("/projects", s.projectCreate)

				r.With(perm(rbac.UsersManage)).Get("/admin", func(w http.ResponseWriter, r *http.Request) {
					http.Redirect(w, r, "/admin/users", http.StatusSeeOther)
				})
				r.With(perm(rbac.UsersManage)).Get("/admin/users", s.adminUsers)
				r.With(perm(rbac.UsersManage)).Post("/admin/users", s.adminUserCreate)
				r.With(perm(rbac.UsersManage)).Post("/admin/users/{id}/active", s.adminUserActive)
				r.With(perm(rbac.UsersManage)).Post("/admin/users/{id}/reset-password", s.adminUserReset)
				r.With(perm(rbac.UsersManage, rbac.RBACManage)).Post("/admin/users/{id}/roles/{roleID}", s.adminUserRole)
				r.With(perm(rbac.RBACManage)).Get("/admin/roles", s.adminRoles)
				r.With(perm(rbac.RBACManage)).Post("/admin/roles", s.adminRoleCreate)
				r.With(perm(rbac.RBACManage)).Post("/admin/roles/{id}/delete", s.adminRoleDelete)
				r.With(perm(rbac.RBACManage)).Post("/admin/roles/{id}/permissions/{permID}", s.adminRolePerm)
			})
		})
	})
	r.NotFound(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "Not Found", http.StatusNotFound) })
	return r
}

func cacheStatic(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=3600")
		h.ServeHTTP(w, r)
	})
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := s.Pool.Ping(ctx); err != nil {
		http.Error(w, "db unavailable", http.StatusServiceUnavailable)
		return
	}
	_, _ = w.Write([]byte("ok"))
}

func (s *Server) csrfFailed(w http.ResponseWriter, r *http.Request) {
	s.Log.Warn("csrf rejected", "path", r.URL.Path, "reason", csrf.FailureReason(r))
	if isHTMX(r) {
		hxMessage(w, "Your session expired. Reload the page and try again.")
	}
	http.Error(w, "Forbidden - reload the page and try again", http.StatusForbidden)
}

// ---- shared helpers -------------------------------------------------------

type View struct {
	User       *rbac.Principal
	CSRFToken  string
	CSRFField  template.HTML
	Title      string
	Nav        string
	Error      string
	Statuses   []string
	Priorities []string
	D          map[string]any
}

func (s *Server) view(r *http.Request, title, nav string, d map[string]any) View {
	return View{
		User: middleware.PrincipalFrom(r.Context()), CSRFToken: csrf.Token(r), CSRFField: csrf.TemplateField(r),
		Title: title, Nav: nav, Statuses: tasks.Statuses, Priorities: tasks.Priorities, D: d,
	}
}

func (s *Server) page(w http.ResponseWriter, r *http.Request, status int, name string, v View) {
	if err := s.View.Page(w, status, name, v); err != nil {
		s.serverError(w, r, err)
	}
}

func (s *Server) partial(w http.ResponseWriter, r *http.Request, name string, v View) {
	if err := s.View.Partial(w, http.StatusOK, name, v); err != nil {
		s.serverError(w, r, err)
	}
}

// serverError logs details and returns a generic message.
func (s *Server) serverError(w http.ResponseWriter, r *http.Request, err error) {
	s.Log.Error("request failed", "err", err, "path", r.URL.Path, "req_id", chimw.GetReqID(r.Context()))
	if isHTMX(r) {
		hxMessage(w, "Something went wrong. Please try again.")
	}
	http.Error(w, "Internal Server Error", http.StatusInternalServerError)
}

// clientError maps domain errors to a status and safe message.
func (s *Server) clientError(w http.ResponseWriter, r *http.Request, err error) {
	status, msg := http.StatusInternalServerError, ""
	switch {
	case errors.Is(err, tasks.ErrNotFound), errors.Is(err, rbac.ErrNotFound):
		status, msg = http.StatusNotFound, "Not found."
	case errors.Is(err, tasks.ErrForbidden), errors.Is(err, rbac.ErrForbidden):
		status, msg = http.StatusForbidden, "You do not have permission to do that."
	case errors.Is(err, rbac.ErrLastAdmin), errors.Is(err, rbac.ErrSystemAdmin), errors.Is(err, rbac.ErrDuplicate),
		errors.Is(err, tasks.ErrDuplicate), errors.Is(err, tasks.ErrBadReference), errors.Is(err, auth.ErrWeakPassword):
		status, msg = http.StatusConflict, err.Error()
	default:
		s.serverError(w, r, err)
		return
	}
	if isHTMX(r) {
		hxMessage(w, msg)
	}
	http.Error(w, msg, status)
}

func isHTMX(r *http.Request) bool { return r.Header.Get("HX-Request") == "true" }

// hxMessage asks the client (static/app.js) to show a toast.
func hxMessage(w http.ResponseWriter, msg string) {
	addTrigger(w, "showMessage", msg)
}

func addTrigger(w http.ResponseWriter, event string, detail any) {
	m := map[string]any{}
	if cur := w.Header().Get("HX-Trigger"); cur != "" {
		_ = json.Unmarshal([]byte(cur), &m)
	}
	m[event] = detail
	b, _ := json.Marshal(m)
	w.Header().Set("HX-Trigger", string(b))
}

func validationMessage(err error) string {
	var ve validator.ValidationErrors
	if errors.As(err, &ve) && len(ve) > 0 {
		return ve[0].Field() + " is invalid."
	}
	return "Invalid input."
}
