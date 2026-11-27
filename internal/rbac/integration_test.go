package rbac_test

// Integration tests against a real PostgreSQL. They DROP all app tables, so
// point TEST_DATABASE_URL at a throwaway database:
//   TEST_DATABASE_URL=postgres://user:pass@localhost:5432/tasktracker_test?sslmode=disable go test ./...

import (
	"context"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"task-tracker/internal/auth"
	"task-tracker/internal/db"
	"task-tracker/internal/rbac"
	"task-tracker/internal/tasks"
)

func TestNotifications(t *testing.T) {
	pool, store := setup(t)
	ctx := context.Background()
	admin := principal(t, pool, "admin")
	ts := &tasks.Store{Pool: pool}

	annID, err := store.CreateUser(ctx, admin, "ann", "Ann", "AnnPassword123")
	if err != nil {
		t.Fatal(err)
	}
	// "nobody" holds only a role without tasks:read, so must never be notified.
	nobodyID, _ := store.CreateUser(ctx, admin, "nobody", "", "NobodyPass123")
	_ = store.CreateRole(ctx, admin, "No Access", "")
	_ = store.SetUserRole(ctx, admin, nobodyID, roleID(t, pool, "Member"), false)
	_ = store.SetUserRole(ctx, admin, nobodyID, roleID(t, pool, "No Access"), true)
	ann := principal(t, pool, "ann")
	if m, err := ts.Mentionable(ctx, ann.ID, "", 10); err != nil || len(m) != 1 || m[0].Username != "admin" {
		t.Fatalf("ann's @-suggestions: want only admin (not herself, not nobody), got %+v %v", m, err)
	}
	for prefix, want := range map[string]int{"an": 1, "adm": 0, "nob": 0, "_": 0} { // as admin: ann matches, self/no-access never
		if m, err := ts.Mentionable(ctx, admin.ID, prefix, 10); err != nil || len(m) != want {
			t.Fatalf("admin searching %q: want %d, got %+v %v", prefix, want, m, err)
		}
	}

	in := tasks.Input{Title: "t", Status: "Todo", Priority: "Low", Labels: []string{}, AssigneeID: &annID}
	taskID, err := ts.Create(ctx, admin, in)
	if err != nil {
		t.Fatal(err)
	}
	in.AssigneeID = &admin.ID
	if _, err := ts.Create(ctx, admin, in); err != nil { // self-assign: no notification
		t.Fatal(err)
	}
	if err := ts.AddComment(ctx, ann, taskID, "@admin @nobody @ghost @ann have a look"); err != nil {
		t.Fatal(err)
	}

	count := func(p *rbac.Principal) ([]tasks.Notification, int) {
		list, unread, err := ts.Notifications(ctx, p.ID)
		if err != nil {
			t.Fatal(err)
		}
		return list, unread
	}
	if list, unread := count(ann); unread != 1 || list[0].Kind != "assigned" {
		t.Fatalf("ann: want 1 assigned (not her own mention), got %d %+v", unread, list)
	}
	adminList, unread := count(admin)
	if unread != 1 || adminList[0].Kind != "mentioned" || adminList[0].ActorName != "Ann" {
		t.Fatalf("admin: want 1 mention from Ann, got %d %+v", unread, adminList)
	}
	if _, unread := count(principal(t, pool, "nobody")); unread != 0 {
		t.Fatal("user without tasks:read must not be notified")
	}

	if _, err := ts.OpenNotification(ctx, ann.ID, adminList[0].ID); !errors.Is(err, tasks.ErrNotFound) {
		t.Fatalf("opening someone else's notification: got %v", err)
	}
	got, err := ts.OpenNotification(ctx, admin.ID, adminList[0].ID)
	if err != nil || got != taskID {
		t.Fatalf("open own: %v %v", got, err)
	}
	if list, unread := count(admin); unread != 0 || len(list) != 0 {
		t.Fatal("opened notification should be deleted")
	}
	if _, err := ts.OpenNotification(ctx, admin.ID, adminList[0].ID); !errors.Is(err, tasks.ErrNotFound) {
		t.Fatal("a deleted notification cannot be opened again")
	}
	if err := ts.ClearNotifications(ctx, ann.ID); err != nil {
		t.Fatal(err)
	}
	if _, unread := count(ann); unread != 0 {
		t.Fatal("clear all should delete every notification")
	}
}

const adminPW = "AdminPassword123"

func setup(t *testing.T) (*pgxpool.Pool, *rbac.Store) {
	t.Helper()
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL not set; skipping database integration test")
	}
	ctx := context.Background()
	pool, err := db.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if _, err := pool.Exec(ctx, `DROP TABLE IF EXISTS notifications, audit_logs, task_comments, tasks, projects, sessions,
		user_roles, role_permissions, permissions, roles, users, goose_db_version CASCADE`); err != nil {
		t.Fatal(err)
	}
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	seed := rbac.AdminSeed{Username: "admin", FullName: "Admin", Password: adminPW, MinLength: 12}
	if err := rbac.Seed(ctx, pool, seed); err != nil {
		t.Fatal(err)
	}
	seed.Password = "DifferentPassword999"
	if err := rbac.Seed(ctx, pool, seed); err != nil { // idempotent, must not reset the password
		t.Fatal(err)
	}
	return pool, &rbac.Store{Pool: pool, MinLength: 12}
}

func principal(t *testing.T, pool *pgxpool.Pool, username string) *rbac.Principal {
	t.Helper()
	var id uuid.UUID
	if err := pool.QueryRow(context.Background(), `SELECT id FROM users WHERE username=$1`, username).Scan(&id); err != nil {
		t.Fatal(err)
	}
	p, err := rbac.LoadPrincipal(context.Background(), pool, id)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func roleID(t *testing.T, pool *pgxpool.Pool, name string) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	if err := pool.QueryRow(context.Background(), `SELECT id FROM roles WHERE name=$1`, name).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestLoginAndLockout(t *testing.T) {
	pool, _ := setup(t)
	ctx := context.Background()
	svc := &auth.Service{Pool: pool, MaxAttempts: 3, Lockout: time.Minute, MinLength: 12}

	res, err := svc.Authenticate(ctx, "admin", adminPW)
	if err != nil {
		t.Fatalf("seeded admin login (seed must not overwrite password): %v", err)
	}
	if p := principal(t, pool, "admin"); !p.IsAdmin || p.ID != res.UserID {
		t.Fatal("seeded admin should hold the Administrator role")
	}
	if _, err := svc.Authenticate(ctx, "nobody", "whatever"); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatal("unknown user must give the generic error")
	}
	for i := 0; i < 3; i++ {
		if _, err := svc.Authenticate(ctx, "admin", "WrongPassword1"); !errors.Is(err, auth.ErrInvalidCredentials) {
			t.Fatal(err)
		}
	}
	if _, err := svc.Authenticate(ctx, "admin", adminPW); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatal("locked account must reject even the right password")
	}
	var n int
	_ = pool.QueryRow(ctx, `SELECT count(*) FROM audit_logs WHERE action IN ('login_failed','account_locked')`).Scan(&n)
	if n < 5 {
		t.Fatalf("failed logins and lockout must be audited and committed, got %d rows", n)
	}
	svc.Now = func() time.Time { return time.Now().Add(2 * time.Minute) }
	if _, err := svc.Authenticate(ctx, "admin", adminPW); err != nil {
		t.Fatalf("lock should expire: %v", err)
	}
}

func TestLastAdminProtection(t *testing.T) {
	pool, store := setup(t)
	ctx := context.Background()
	admin := principal(t, pool, "admin")
	adminRole := roleID(t, pool, rbac.AdminRole)

	if err := store.SetActive(ctx, admin, admin.ID, false); !errors.Is(err, rbac.ErrLastAdmin) {
		t.Fatalf("deactivating last admin: got %v", err)
	}
	if err := store.SetUserRole(ctx, admin, admin.ID, adminRole, false); !errors.Is(err, rbac.ErrLastAdmin) {
		t.Fatalf("revoking last admin role: got %v", err)
	}
	if err := store.DeleteRole(ctx, admin, adminRole); !errors.Is(err, rbac.ErrSystemAdmin) {
		t.Fatalf("deleting admin role: got %v", err)
	}

	// With a second admin, demotion works, and concurrent deactivations leave exactly one admin.
	id2, err := store.CreateUser(ctx, admin, "admin2", "Second", "SecondAdmin123")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetUserRole(ctx, admin, id2, adminRole, true); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, target := range []uuid.UUID{admin.ID, id2} {
		wg.Add(1)
		go func(i int, target uuid.UUID) {
			defer wg.Done()
			errs[i] = store.SetActive(ctx, admin, target, false)
		}(i, target)
	}
	wg.Wait()
	failed := 0
	for _, e := range errs {
		if errors.Is(e, rbac.ErrLastAdmin) {
			failed++
		} else if e != nil {
			t.Fatal(e)
		}
	}
	if failed != 1 {
		t.Fatalf("exactly one concurrent deactivation must fail, got %v", errs)
	}
}

func TestNonAdminCannotEscalate(t *testing.T) {
	pool, store := setup(t)
	ctx := context.Background()
	admin := principal(t, pool, "admin")

	// A user manager (users:manage + rbac:manage, not system admin).
	uid, err := store.CreateUser(ctx, admin, "manager", "", "ManagerPass123")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CreateRole(ctx, admin, "User Manager", ""); err != nil {
		t.Fatal(err)
	}
	mgrRole := roleID(t, pool, "User Manager")
	for _, code := range []string{rbac.UsersManage, rbac.RBACManage} {
		var pid uuid.UUID
		_ = pool.QueryRow(ctx, `SELECT id FROM permissions WHERE code=$1`, code).Scan(&pid)
		if err := store.SetRolePermission(ctx, admin, mgrRole, pid, true); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.SetUserRole(ctx, admin, uid, mgrRole, true); err != nil {
		t.Fatal(err)
	}
	mgr := principal(t, pool, "manager")
	if mgr.IsAdmin || !mgr.Can(rbac.UsersManage) {
		t.Fatal("manager setup wrong")
	}

	if err := store.SetUserRole(ctx, mgr, mgr.ID, roleID(t, pool, rbac.AdminRole), true); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("self-promotion to admin: got %v", err)
	}
	if _, err := store.ResetPassword(ctx, mgr, admin.ID); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("resetting an admin's password: got %v", err)
	}
	if err := store.SetActive(ctx, mgr, admin.ID, false); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("deactivating an admin: got %v", err)
	}
}
