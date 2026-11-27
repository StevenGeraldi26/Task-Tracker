package rbac

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"task-tracker/internal/audit"
	"task-tracker/internal/auth"
	"task-tracker/internal/db"
)

var (
	ErrNotFound      = errors.New("not found")
	ErrLastAdmin     = errors.New("at least one active administrator must remain")
	ErrForbidden     = errors.New("not allowed")
	ErrDuplicate     = errors.New("already exists")
	ErrSystemAdmin   = errors.New("the administrator role always has every permission and cannot be changed or deleted")
	adminGuardLockID = int64(0x7461736b61646d) // arbitrary constant for pg_advisory_xact_lock
)

// LoadPrincipal loads a user and its effective permissions (one join).
func LoadPrincipal(ctx context.Context, q db.DBTX, id uuid.UUID) (*Principal, error) {
	p := &Principal{ID: id, Perms: map[string]bool{}}
	err := q.QueryRow(ctx,
		`SELECT username, full_name, is_active, must_change_password, session_epoch,
		        EXISTS (SELECT 1 FROM user_roles ur JOIN roles r ON r.id = ur.role_id
		                WHERE ur.user_id = u.id AND r.is_system_admin)
		 FROM users u WHERE id = $1`, id).
		Scan(&p.Username, &p.FullName, &p.Active, &p.MustChangePassword, &p.SessionEpoch, &p.IsAdmin)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	rows, err := q.Query(ctx,
		`SELECT DISTINCT p.code FROM user_roles ur
		 JOIN role_permissions rp ON rp.role_id = ur.role_id
		 JOIN permissions p ON p.id = rp.permission_id
		 WHERE ur.user_id = $1`, id)
	if err != nil {
		return nil, err
	}
	codes, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	for _, c := range codes {
		p.Perms[c] = true
	}
	return p, nil
}

// ---- admin store ----------------------------------------------------------

type Store struct {
	Pool      *pgxpool.Pool
	MinLength int
	// ForceChange sets must_change_password on admin-created accounts.
	ForceChange bool
}

type UserRow struct {
	ID          uuid.UUID
	Username    string
	FullName    string
	IsActive    bool
	MustChange  bool
	LockedUntil *time.Time
	IsAdmin     bool
	RoleIDs     map[uuid.UUID]bool
	CreatedAt   time.Time
}

func (u UserRow) Locked() bool { return u.LockedUntil != nil && u.LockedUntil.After(time.Now()) }

type Role struct {
	ID          uuid.UUID
	Name        string
	Description string
	SystemAdmin bool
	UserCount   int
}

type Permission struct {
	ID          uuid.UUID
	Code        string
	Description string
}

func (s *Store) ListUsers(ctx context.Context) ([]UserRow, error) {
	rows, err := s.Pool.Query(ctx,
		`SELECT u.id, u.username, u.full_name, u.is_active, u.must_change_password, u.locked_until, u.created_at,
		        COALESCE(array_agg(ur.role_id) FILTER (WHERE ur.role_id IS NOT NULL), '{}'),
		        COALESCE(bool_or(r.is_system_admin), FALSE)
		 FROM users u
		 LEFT JOIN user_roles ur ON ur.user_id = u.id
		 LEFT JOIN roles r ON r.id = ur.role_id
		 GROUP BY u.id ORDER BY u.username`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []UserRow
	for rows.Next() {
		var u UserRow
		var roleIDs []uuid.UUID
		if err := rows.Scan(&u.ID, &u.Username, &u.FullName, &u.IsActive, &u.MustChange, &u.LockedUntil,
			&u.CreatedAt, &roleIDs, &u.IsAdmin); err != nil {
			return nil, err
		}
		u.RoleIDs = map[uuid.UUID]bool{}
		for _, id := range roleIDs {
			u.RoleIDs[id] = true
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *Store) GetUser(ctx context.Context, id uuid.UUID) (UserRow, error) {
	users, err := s.ListUsers(ctx) // shortcut: loads all users; fine for an internal team, add a WHERE if users grow past ~1k
	if err != nil {
		return UserRow{}, err
	}
	for _, u := range users {
		if u.ID == id {
			return u, nil
		}
	}
	return UserRow{}, ErrNotFound
}

// ActiveUsers returns id/name pairs for assignee pickers.
func (s *Store) ActiveUsers(ctx context.Context) ([]UserRow, error) {
	all, err := s.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	out := all[:0]
	for _, u := range all {
		if u.IsActive {
			out = append(out, u)
		}
	}
	return out, nil
}

func (s *Store) ListRoles(ctx context.Context) ([]Role, error) {
	rows, err := s.Pool.Query(ctx,
		`SELECT r.id, r.name, r.description, r.is_system_admin, count(ur.user_id)::int
		 FROM roles r LEFT JOIN user_roles ur ON ur.role_id = r.id
		 GROUP BY r.id ORDER BY r.is_system_admin DESC, r.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Role
	for rows.Next() {
		var r Role
		if err := rows.Scan(&r.ID, &r.Name, &r.Description, &r.SystemAdmin, &r.UserCount); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) ListPermissions(ctx context.Context) ([]Permission, error) {
	rows, err := s.Pool.Query(ctx, `SELECT id, code, description FROM permissions ORDER BY resource, action`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Permission
	for rows.Next() {
		var p Permission
		if err := rows.Scan(&p.ID, &p.Code, &p.Description); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// Matrix returns role -> permission -> granted.
func (s *Store) Matrix(ctx context.Context) (map[uuid.UUID]map[uuid.UUID]bool, error) {
	rows, err := s.Pool.Query(ctx, `SELECT role_id, permission_id FROM role_permissions`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	m := map[uuid.UUID]map[uuid.UUID]bool{}
	for rows.Next() {
		var r, p uuid.UUID
		if err := rows.Scan(&r, &p); err != nil {
			return nil, err
		}
		if m[r] == nil {
			m[r] = map[uuid.UUID]bool{}
		}
		m[r][p] = true
	}
	return m, rows.Err()
}

// CreateUser creates an account with the Member role.
func (s *Store) CreateUser(ctx context.Context, actor *Principal, username, fullName, password string) (uuid.UUID, error) {
	if err := auth.CheckPolicy(password, s.MinLength); err != nil {
		return uuid.Nil, err
	}
	hash, err := auth.HashPassword(password)
	if err != nil {
		return uuid.Nil, err
	}
	var id uuid.UUID
	err = pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx,
			`INSERT INTO users (username, full_name, password_hash, must_change_password)
			 VALUES ($1, $2, $3, $4) RETURNING id`, username, fullName, hash, s.ForceChange).Scan(&id)
		if isUniqueViolation(err) {
			return ErrDuplicate
		}
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx,
			`INSERT INTO user_roles (user_id, role_id) SELECT $1, id FROM roles WHERE name = 'Member'`, id); err != nil {
			return err
		}
		return audit.Log(ctx, tx, audit.Entry{ActorID: &actor.ID, Action: "user_created", TargetType: "user",
			TargetID: id.String(), Meta: map[string]any{"username": username}})
	})
	return id, err
}

// guardAdminTarget blocks non-admins from changing administrator accounts
// (otherwise users:manage could reset an admin's password and take over).
func guardAdminTarget(ctx context.Context, tx pgx.Tx, actor *Principal, target uuid.UUID) error {
	var targetAdmin bool
	err := tx.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM user_roles ur JOIN roles r ON r.id = ur.role_id
		                WHERE ur.user_id = $1 AND r.is_system_admin)`, target).Scan(&targetAdmin)
	if err != nil {
		return err
	}
	if targetAdmin && !actor.IsAdmin {
		return ErrForbidden
	}
	return nil
}

// withAdminGuard serialises every change that can reduce the admin count and
// rolls back if no active administrator would remain.
func (s *Store) withAdminGuard(ctx context.Context, fn func(pgx.Tx) error) error {
	return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, adminGuardLockID); err != nil {
			return err
		}
		if err := fn(tx); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(ctx,
			`SELECT count(DISTINCT u.id) FROM users u
			 JOIN user_roles ur ON ur.user_id = u.id
			 JOIN roles r ON r.id = ur.role_id
			 WHERE r.is_system_admin AND u.is_active`).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			return ErrLastAdmin
		}
		return nil
	})
}

func (s *Store) SetActive(ctx context.Context, actor *Principal, target uuid.UUID, active bool) error {
	return s.withAdminGuard(ctx, func(tx pgx.Tx) error {
		if err := guardAdminTarget(ctx, tx, actor, target); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx,
			`UPDATE users SET is_active = $2, session_epoch = session_epoch + CASE WHEN $2 THEN 0 ELSE 1 END,
			        failed_login_attempts = 0, locked_until = NULL, updated_at = now()
			 WHERE id = $1`, target, active)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		action := "user_deactivated"
		if active {
			action = "user_activated"
		}
		return audit.Log(ctx, tx, audit.Entry{ActorID: &actor.ID, Action: action, TargetType: "user", TargetID: target.String()})
	})
}

// ResetPassword sets a random temporary password, forces a change at next
// login and ends the user's existing sessions. Returns the temporary password.
func (s *Store) ResetPassword(ctx context.Context, actor *Principal, target uuid.UUID) (string, error) {
	n := s.MinLength
	if n < 16 {
		n = 16
	}
	temp, err := auth.TempPassword(n)
	if err != nil {
		return "", err
	}
	hash, err := auth.HashPassword(temp)
	if err != nil {
		return "", err
	}
	err = pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		if err := guardAdminTarget(ctx, tx, actor, target); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx,
			`UPDATE users SET password_hash = $2, must_change_password = TRUE, failed_login_attempts = 0,
			        locked_until = NULL, session_epoch = session_epoch + 1, updated_at = now()
			 WHERE id = $1`, target, hash)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return audit.Log(ctx, tx, audit.Entry{ActorID: &actor.ID, Action: "password_reset", TargetType: "user", TargetID: target.String()})
	})
	return temp, err
}

// SetUserRole grants or revokes a role. Only administrators may grant or revoke
// a system-admin role, and the last active administrator cannot lose it.
func (s *Store) SetUserRole(ctx context.Context, actor *Principal, target, roleID uuid.UUID, grant bool) error {
	return s.withAdminGuard(ctx, func(tx pgx.Tx) error {
		var roleName string
		var sysAdmin bool
		err := tx.QueryRow(ctx, `SELECT name, is_system_admin FROM roles WHERE id = $1`, roleID).Scan(&roleName, &sysAdmin)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if sysAdmin && !actor.IsAdmin {
			return ErrForbidden
		}
		if err := guardAdminTarget(ctx, tx, actor, target); err != nil {
			return err
		}
		q := `DELETE FROM user_roles WHERE user_id = $1 AND role_id = $2`
		action := "role_revoked"
		if grant {
			q = `INSERT INTO user_roles (user_id, role_id) SELECT $1, $2 WHERE EXISTS (SELECT 1 FROM users WHERE id = $1)
			     ON CONFLICT DO NOTHING`
			action = "role_granted"
		}
		if _, err := tx.Exec(ctx, q, target, roleID); err != nil {
			return err
		}
		return audit.Log(ctx, tx, audit.Entry{ActorID: &actor.ID, Action: action, TargetType: "user",
			TargetID: target.String(), Meta: map[string]any{"role": roleName}})
	})
}

func (s *Store) CreateRole(ctx context.Context, actor *Principal, name, desc string) error {
	return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		var id uuid.UUID
		err := tx.QueryRow(ctx, `INSERT INTO roles (name, description) VALUES ($1, $2) RETURNING id`, name, desc).Scan(&id)
		if isUniqueViolation(err) {
			return ErrDuplicate
		}
		if err != nil {
			return err
		}
		return audit.Log(ctx, tx, audit.Entry{ActorID: &actor.ID, Action: "role_created", TargetType: "role",
			TargetID: id.String(), Meta: map[string]any{"name": name}})
	})
}

func (s *Store) DeleteRole(ctx context.Context, actor *Principal, roleID uuid.UUID) error {
	return s.withAdminGuard(ctx, func(tx pgx.Tx) error {
		var name string
		var sysAdmin bool
		err := tx.QueryRow(ctx, `SELECT name, is_system_admin FROM roles WHERE id = $1`, roleID).Scan(&name, &sysAdmin)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if sysAdmin {
			return ErrSystemAdmin
		}
		if _, err := tx.Exec(ctx, `DELETE FROM roles WHERE id = $1`, roleID); err != nil {
			return err
		}
		return audit.Log(ctx, tx, audit.Entry{ActorID: &actor.ID, Action: "role_deleted", TargetType: "role",
			TargetID: roleID.String(), Meta: map[string]any{"name": name}})
	})
}

func (s *Store) SetRolePermission(ctx context.Context, actor *Principal, roleID, permID uuid.UUID, grant bool) error {
	return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		var roleName, code string
		var sysAdmin bool
		err := tx.QueryRow(ctx,
			`SELECT r.name, r.is_system_admin, p.code FROM roles r, permissions p WHERE r.id = $1 AND p.id = $2`,
			roleID, permID).Scan(&roleName, &sysAdmin, &code)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if sysAdmin {
			return ErrSystemAdmin
		}
		q := `DELETE FROM role_permissions WHERE role_id = $1 AND permission_id = $2`
		action := "permission_revoked"
		if grant {
			q = `INSERT INTO role_permissions (role_id, permission_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`
			action = "permission_granted"
		}
		if _, err := tx.Exec(ctx, q, roleID, permID); err != nil {
			return err
		}
		return audit.Log(ctx, tx, audit.Entry{ActorID: &actor.ID, Action: action, TargetType: "role",
			TargetID: roleID.String(), Meta: map[string]any{"role": roleName, "permission": code}})
	})
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

// ---- seed -----------------------------------------------------------------

type AdminSeed struct {
	Username, FullName, Password string
	MinLength                    int
	MustChange                   bool
}

// Seed creates permissions, standard roles and the initial admin. Idempotent:
// existing rows (including admin edits to role permissions and the admin's
// password) are never overwritten.
func Seed(ctx context.Context, pool *pgxpool.Pool, admin AdminSeed) error {
	return pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, adminGuardLockID); err != nil {
			return err
		}
		for _, p := range AllPermissions {
			if _, err := tx.Exec(ctx,
				`INSERT INTO permissions (resource, action, code, description) VALUES ($1, $2, $3, $4)
				 ON CONFLICT (code) DO NOTHING`, p.Resource, p.Action, p.Code(), p.Description); err != nil {
				return fmt.Errorf("seed permission %s: %w", p.Code(), err)
			}
		}
		for _, r := range StandardRoles {
			var id uuid.UUID
			err := tx.QueryRow(ctx,
				`INSERT INTO roles (name, description, is_system_admin) VALUES ($1, $2, $3)
				 ON CONFLICT (name) DO NOTHING RETURNING id`, r.Name, r.Description, r.SystemAdmin).Scan(&id)
			if errors.Is(err, pgx.ErrNoRows) {
				continue // role already exists: keep whatever admins configured
			}
			if err != nil {
				return fmt.Errorf("seed role %s: %w", r.Name, err)
			}
			codes := r.Perms
			if r.SystemAdmin {
				for _, p := range AllPermissions {
					codes = append(codes, p.Code())
				}
			}
			if _, err := tx.Exec(ctx,
				`INSERT INTO role_permissions (role_id, permission_id)
				 SELECT $1, id FROM permissions WHERE code = ANY($2) ON CONFLICT DO NOTHING`, id, codes); err != nil {
				return err
			}
		}

		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE username = $1)`, admin.Username).Scan(&exists); err != nil {
			return err
		}
		if exists {
			return nil
		}
		if admin.Password == "" {
			return errors.New("ADMIN_PASSWORD must be set to create the initial administrator")
		}
		if err := auth.CheckPolicy(admin.Password, admin.MinLength); err != nil {
			return fmt.Errorf("ADMIN_PASSWORD: %w", err)
		}
		hash, err := auth.HashPassword(admin.Password)
		if err != nil {
			return err
		}
		var id uuid.UUID
		if err := tx.QueryRow(ctx,
			`INSERT INTO users (username, full_name, password_hash, must_change_password) VALUES ($1, $2, $3, $4) RETURNING id`,
			admin.Username, admin.FullName, hash, admin.MustChange).Scan(&id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx,
			`INSERT INTO user_roles (user_id, role_id) SELECT $1, id FROM roles WHERE name = $2`, id, AdminRole); err != nil {
			return err
		}
		return audit.Log(ctx, tx, audit.Entry{Action: "admin_seeded", TargetType: "user", TargetID: id.String(),
			Meta: map[string]any{"username": admin.Username}})
	})
}
