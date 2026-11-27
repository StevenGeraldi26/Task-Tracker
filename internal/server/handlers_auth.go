package server

import (
	"errors"
	"net/http"
	"strings"

	"task-tracker/internal/auth"
	"task-tracker/internal/middleware"
)

const genericLoginError = "Invalid username or password."

func (s *Server) loginForm(w http.ResponseWriter, r *http.Request) {
	if middleware.PrincipalFrom(r.Context()) != nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	s.page(w, r, http.StatusOK, "login", s.view(r, "Sign in", "", nil))
}

func (s *Server) loginRateLimited(w http.ResponseWriter, r *http.Request) {
	v := s.view(r, "Sign in", "", nil)
	v.Error = "Too many sign-in attempts. Wait a minute and try again."
	s.page(w, r, http.StatusTooManyRequests, "login", v)
}

type loginInput struct {
	Username string `validate:"required,username"`
	Password string `validate:"required,max=256"`
}

func (s *Server) loginSubmit(w http.ResponseWriter, r *http.Request) {
	in := loginInput{
		Username: strings.ToLower(strings.TrimSpace(r.PostFormValue("username"))),
		Password: r.PostFormValue("password"),
	}
	fail := func() {
		v := s.view(r, "Sign in", "", map[string]any{"Username": in.Username})
		v.Error = genericLoginError
		s.page(w, r, http.StatusUnauthorized, "login", v)
	}
	if err := s.Validate.Struct(in); err != nil {
		fail()
		return
	}
	res, err := s.Auth.Authenticate(r.Context(), in.Username, in.Password)
	if errors.Is(err, auth.ErrInvalidCredentials) {
		fail()
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	// new token on privilege change prevents session fixation
	if err := s.Sessions.RenewToken(r.Context()); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.Sessions.Put(r.Context(), middleware.SessionUserID, res.UserID.String())
	s.Sessions.Put(r.Context(), middleware.SessionEpoch, res.SessionEpoch)
	to := "/"
	if res.MustChange {
		to = "/account/password"
	}
	http.Redirect(w, r, to, http.StatusSeeOther)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if err := s.Sessions.Destroy(r.Context()); err != nil {
		s.serverError(w, r, err)
		return
	}
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) passwordForm(w http.ResponseWriter, r *http.Request) {
	s.page(w, r, http.StatusOK, "password", s.view(r, "Change password", "", map[string]any{"MinLength": s.Cfg.PasswordMinLength}))
}

func (s *Server) passwordSubmit(w http.ResponseWriter, r *http.Request) {
	p := middleware.PrincipalFrom(r.Context())
	current, next := r.PostFormValue("current_password"), r.PostFormValue("new_password")
	v := s.view(r, "Change password", "", map[string]any{"MinLength": s.Cfg.PasswordMinLength})
	if next != r.PostFormValue("confirm_password") {
		v.Error = "The new passwords do not match."
		s.page(w, r, http.StatusUnprocessableEntity, "password", v)
		return
	}
	epoch, err := s.Auth.ChangePassword(r.Context(), p.ID, current, next)
	switch {
	case errors.Is(err, auth.ErrInvalidCredentials):
		v.Error = "Your current password is incorrect."
	case errors.Is(err, auth.ErrWeakPassword):
		v.Error = "New password " + strings.TrimPrefix(err.Error(), "weak password: ")
	case err != nil:
		s.serverError(w, r, err)
		return
	}
	if v.Error != "" {
		s.page(w, r, http.StatusUnprocessableEntity, "password", v)
		return
	}
	// keep this session (others are invalidated by the epoch bump) but rotate its token
	if err := s.Sessions.RenewToken(r.Context()); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.Sessions.Put(r.Context(), middleware.SessionEpoch, epoch)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}
