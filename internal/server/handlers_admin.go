package server

import (
	"net/http"
	"strings"

	"github.com/google/uuid"

	"task-tracker/internal/middleware"
)

func (s *Server) adminUsers(w http.ResponseWriter, r *http.Request) {
	s.renderAdminUsers(w, r, http.StatusOK, "", nil)
}

func (s *Server) renderAdminUsers(w http.ResponseWriter, r *http.Request, status int, msg string, extra map[string]any) {
	users, err := s.RBAC.ListUsers(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	roles, err := s.RBAC.ListRoles(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	d := map[string]any{"Users": users, "Roles": roles, "Tab": "users", "MinLength": s.Cfg.PasswordMinLength}
	for k, v := range extra {
		d[k] = v
	}
	v := s.view(r, "Admin console", "admin", d)
	v.Error = msg
	s.page(w, r, status, "admin_users", v)
}

type newUserInput struct {
	Username string `validate:"required,username"`
	FullName string `validate:"max=100"`
	Password string `validate:"required,max=256"`
}

func (s *Server) adminUserCreate(w http.ResponseWriter, r *http.Request) {
	in := newUserInput{
		Username: strings.ToLower(strings.TrimSpace(r.PostFormValue("username"))),
		FullName: strings.TrimSpace(r.PostFormValue("full_name")),
		Password: r.PostFormValue("password"),
	}
	if err := s.Validate.Struct(in); err != nil {
		msg := validationMessage(err)
		if strings.HasPrefix(msg, "Username") {
			msg = "Username must be 3-32 characters: lower-case letters, digits, '.', '_' or '-'."
		}
		s.renderAdminUsers(w, r, http.StatusUnprocessableEntity, msg, nil)
		return
	}
	_, err := s.RBAC.CreateUser(r.Context(), middleware.PrincipalFrom(r.Context()), in.Username, in.FullName, in.Password)
	if err != nil {
		if m := userMessage(err); m != "" {
			s.renderAdminUsers(w, r, http.StatusUnprocessableEntity, m, nil)
			return
		}
		s.serverError(w, r, err)
		return
	}
	http.Redirect(w, r, "/admin/users", http.StatusSeeOther)
}

// renderUserRow re-renders one table row after an HTMX action.
func (s *Server) renderUserRow(w http.ResponseWriter, r *http.Request, id uuid.UUID, extra map[string]any) {
	u, err := s.RBAC.GetUser(r.Context(), id)
	if err != nil {
		s.clientError(w, r, err)
		return
	}
	roles, err := s.RBAC.ListRoles(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	d := map[string]any{"U": u, "Roles": roles}
	for k, v := range extra {
		d[k] = v
	}
	s.partial(w, r, "user_row", s.view(r, "", "", d))
}

func (s *Server) adminUserActive(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}
	active := r.PostFormValue("active") == "true"
	if err := s.RBAC.SetActive(r.Context(), middleware.PrincipalFrom(r.Context()), id, active); err != nil {
		if m := userMessage(err); m != "" {
			hxMessage(w, m)
		} else {
			s.serverError(w, r, err)
			return
		}
	}
	s.renderUserRow(w, r, id, nil)
}

func (s *Server) adminUserReset(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}
	temp, err := s.RBAC.ResetPassword(r.Context(), middleware.PrincipalFrom(r.Context()), id)
	if err != nil {
		if m := userMessage(err); m != "" {
			hxMessage(w, m)
			s.renderUserRow(w, r, id, nil)
			return
		}
		s.serverError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	s.renderUserRow(w, r, id, map[string]any{"TempPassword": temp})
}

func (s *Server) adminUserRole(w http.ResponseWriter, r *http.Request) {
	id, ok1 := pathID(r, "id")
	roleID, ok2 := pathID(r, "roleID")
	if !ok1 || !ok2 {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}
	grant := r.PostFormValue("granted") == "on"
	if err := s.RBAC.SetUserRole(r.Context(), middleware.PrincipalFrom(r.Context()), id, roleID, grant); err != nil {
		if m := userMessage(err); m != "" {
			hxMessage(w, m)
		} else {
			s.serverError(w, r, err)
			return
		}
	}
	s.renderUserRow(w, r, id, nil)
}

// ---- roles ------------------------------------------------------------------

func (s *Server) adminRoles(w http.ResponseWriter, r *http.Request) {
	s.renderAdminRoles(w, r, http.StatusOK, "")
}

func (s *Server) renderAdminRoles(w http.ResponseWriter, r *http.Request, status int, msg string) {
	roles, err := s.RBAC.ListRoles(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	perms, err := s.RBAC.ListPermissions(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	matrix, err := s.RBAC.Matrix(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	v := s.view(r, "Admin console", "admin", map[string]any{"Roles": roles, "Perms": perms, "Matrix": matrix, "Tab": "roles"})
	v.Error = msg
	s.page(w, r, status, "admin_roles", v)
}

type roleInput struct {
	Name        string `validate:"required,min=2,max=64"`
	Description string `validate:"max=200"`
}

func (s *Server) adminRoleCreate(w http.ResponseWriter, r *http.Request) {
	in := roleInput{Name: strings.TrimSpace(r.PostFormValue("name")), Description: strings.TrimSpace(r.PostFormValue("description"))}
	if err := s.Validate.Struct(in); err != nil {
		s.renderAdminRoles(w, r, http.StatusUnprocessableEntity, "Role name must be 2-64 characters.")
		return
	}
	if err := s.RBAC.CreateRole(r.Context(), middleware.PrincipalFrom(r.Context()), in.Name, in.Description); err != nil {
		if m := userMessage(err); m != "" {
			s.renderAdminRoles(w, r, http.StatusConflict, m)
			return
		}
		s.serverError(w, r, err)
		return
	}
	http.Redirect(w, r, "/admin/roles", http.StatusSeeOther)
}

func (s *Server) adminRoleDelete(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}
	if err := s.RBAC.DeleteRole(r.Context(), middleware.PrincipalFrom(r.Context()), id); err != nil {
		if m := userMessage(err); m != "" {
			s.renderAdminRoles(w, r, http.StatusConflict, m)
			return
		}
		s.serverError(w, r, err)
		return
	}
	http.Redirect(w, r, "/admin/roles", http.StatusSeeOther)
}

func (s *Server) adminRolePerm(w http.ResponseWriter, r *http.Request) {
	roleID, ok1 := pathID(r, "id")
	permID, ok2 := pathID(r, "permID")
	if !ok1 || !ok2 {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}
	grant := r.PostFormValue("granted") == "on"
	if err := s.RBAC.SetRolePermission(r.Context(), middleware.PrincipalFrom(r.Context()), roleID, permID, grant); err != nil {
		s.clientError(w, r, err)
		return
	}
	hxMessage(w, "Permission updated.")
	w.WriteHeader(http.StatusNoContent)
}
