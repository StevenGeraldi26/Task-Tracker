// Package rbac holds roles, permissions, the principal model and admin operations.
package rbac

import "github.com/google/uuid"

const (
	TasksCreate    = "tasks:create"
	TasksRead      = "tasks:read"
	TasksUpdate    = "tasks:update"
	TasksDelete    = "tasks:delete"
	TasksAssign    = "tasks:assign"
	TasksComment   = "tasks:comment"
	ProjectsManage = "projects:manage"
	UsersManage    = "users:manage"
	RBACManage     = "rbac:manage"
)

type PermDef struct{ Resource, Action, Description string }

func (p PermDef) Code() string { return p.Resource + ":" + p.Action }

// AllPermissions is seeded on startup.
var AllPermissions = []PermDef{
	{"tasks", "create", "Create tasks"},
	{"tasks", "read", "View tasks, board and dashboard"},
	{"tasks", "update", "Edit tasks you report or are assigned to"},
	{"tasks", "delete", "Archive tasks you reported"},
	{"tasks", "assign", "Assign tasks to other users"},
	{"tasks", "comment", "Comment on tasks"},
	{"projects", "manage", "Create projects; edit/archive any task"},
	{"users", "manage", "Create, deactivate and reset passwords of users"},
	{"rbac", "manage", "Manage roles, permissions and role assignments (admin-equivalent)"},
}

const AdminRole = "Administrator"

type RoleDef struct {
	Name, Description string
	SystemAdmin       bool
	Perms             []string
}

// StandardRoles are created on first start only; later edits by admins are kept.
var StandardRoles = []RoleDef{
	{AdminRole, "Full system access", true, nil}, // system-admin roles imply every permission
	{"Project Lead", "Manages projects and all tasks", false,
		[]string{TasksCreate, TasksRead, TasksUpdate, TasksDelete, TasksAssign, TasksComment, ProjectsManage}},
	{"Member", "Works on own and assigned tasks", false,
		[]string{TasksCreate, TasksRead, TasksUpdate, TasksComment}},
	{"Viewer", "Read-only access", false, []string{TasksRead}},
}

// Principal is the authenticated user for one request. Loaded fresh from the
// database each request so role/permission changes apply immediately.
type Principal struct {
	ID                 uuid.UUID
	Username           string
	FullName           string
	Active             bool
	MustChangePassword bool
	SessionEpoch       int
	IsAdmin            bool
	Perms              map[string]bool
}

func (p *Principal) Can(code string) bool {
	return p != nil && (p.IsAdmin || p.Perms[code])
}

func (p *Principal) DisplayName() string {
	if p.FullName != "" {
		return p.FullName
	}
	return p.Username
}
