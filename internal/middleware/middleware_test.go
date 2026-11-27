package middleware

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/alexedwards/scs/v2"
	"github.com/alexedwards/scs/v2/memstore"
	"github.com/google/uuid"

	"task-tracker/internal/rbac"
)

var ok = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })

func reqAs(p *rbac.Principal, method, path string) *http.Request {
	r := httptest.NewRequest(method, path, nil)
	if p != nil {
		r = r.WithContext(WithPrincipal(r.Context(), p))
	}
	return r
}

func TestRequirePerm(t *testing.T) {
	viewer := &rbac.Principal{ID: uuid.New(), Perms: map[string]bool{rbac.TasksRead: true}}
	admin := &rbac.Principal{ID: uuid.New(), IsAdmin: true, Perms: map[string]bool{}}
	cases := []struct {
		name  string
		p     *rbac.Principal
		perms []string
		htmx  bool
		want  int
	}{
		{"anonymous redirected", nil, []string{rbac.TasksRead}, false, http.StatusSeeOther},
		{"anonymous htmx gets 401", nil, []string{rbac.TasksRead}, true, http.StatusUnauthorized},
		{"viewer can read", viewer, []string{rbac.TasksRead}, false, http.StatusOK},
		{"viewer cannot create", viewer, []string{rbac.TasksCreate}, false, http.StatusForbidden},
		{"all permissions required", viewer, []string{rbac.TasksRead, rbac.UsersManage}, false, http.StatusForbidden},
		{"admin implies everything", admin, []string{rbac.UsersManage, rbac.RBACManage}, false, http.StatusOK},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := reqAs(c.p, http.MethodPost, "/x")
			if c.htmx {
				r.Header.Set("HX-Request", "true")
			}
			w := httptest.NewRecorder()
			RequirePerm(c.perms...)(ok).ServeHTTP(w, r)
			if w.Code != c.want {
				t.Fatalf("got %d want %d", w.Code, c.want)
			}
		})
	}
}

func TestRequirePasswordCurrent(t *testing.T) {
	w := httptest.NewRecorder()
	RequirePasswordCurrent(ok).ServeHTTP(w, reqAs(&rbac.Principal{MustChangePassword: true}, "GET", "/"))
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/account/password" {
		t.Fatalf("got %d %q", w.Code, w.Header().Get("Location"))
	}
}

// TestAuthenticate covers active users, stale session epochs and deactivated users.
func TestAuthenticate(t *testing.T) {
	id := uuid.New()
	user := &rbac.Principal{ID: id, Active: true, SessionEpoch: 2, Perms: map[string]bool{}}
	load := func(_ context.Context, got uuid.UUID) (*rbac.Principal, error) {
		if got != id {
			return nil, rbac.ErrNotFound
		}
		cp := *user
		return &cp, nil
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	run := func(epoch int, active bool) *rbac.Principal {
		user.Active = active
		sm := scs.New()
		sm.Store = memstore.New()
		var seen *rbac.Principal
		inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { seen = PrincipalFrom(r.Context()) })
		// first request stores the session, second one authenticates with it
		set := sm.LoadAndSave(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			sm.Put(r.Context(), SessionUserID, id.String())
			sm.Put(r.Context(), SessionEpoch, epoch)
		}))
		w := httptest.NewRecorder()
		set.ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
		r := httptest.NewRequest("GET", "/", nil)
		for _, c := range w.Result().Cookies() {
			r.AddCookie(c)
		}
		sm.LoadAndSave(Authenticate(sm, load, log)(inner)).ServeHTTP(httptest.NewRecorder(), r)
		return seen
	}

	if p := run(2, true); p == nil || p.ID != id {
		t.Fatal("valid session should authenticate")
	}
	if p := run(1, true); p != nil {
		t.Fatal("stale epoch (password reset) must not authenticate")
	}
	if p := run(2, false); p != nil {
		t.Fatal("deactivated user must not authenticate")
	}
}

func TestSecurityHeaders(t *testing.T) {
	w := httptest.NewRecorder()
	SecurityHeaders(ok).ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
	for _, h := range []string{"Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy"} {
		if w.Header().Get(h) == "" {
			t.Errorf("missing %s", h)
		}
	}
}
