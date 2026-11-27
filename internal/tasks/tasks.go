// Package tasks stores tasks, comments and projects and applies record-level access rules.
package tasks

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"task-tracker/internal/audit"
	"task-tracker/internal/rbac"
)

var (
	Statuses   = []string{"Todo", "In Progress", "In Review", "Blocked", "Done"}
	Priorities = []string{"Low", "Medium", "High", "Critical"}

	ErrNotFound  = errors.New("task not found")
	ErrForbidden = errors.New("not allowed")
)

type Task struct {
	ID           uuid.UUID  `db:"id"`
	ProjectID    *uuid.UUID `db:"project_id"`
	ProjectName  *string    `db:"project_name"`
	Title        string     `db:"title"`
	Description  string     `db:"description"`
	Status       string     `db:"status"`
	Priority     string     `db:"priority"`
	AssigneeID   *uuid.UUID `db:"assignee_id"`
	AssigneeName *string    `db:"assignee_name"`
	ReporterID   uuid.UUID  `db:"reporter_id"`
	ReporterName string     `db:"reporter_name"`
	DueDate      *time.Time `db:"due_date"`
	Labels       []string   `db:"labels"`
	CreatedAt    time.Time  `db:"created_at"`
	UpdatedAt    time.Time  `db:"updated_at"`
}

func (t Task) Overdue() bool {
	return t.DueDate != nil && t.Status != "Done" && t.DueDate.Before(time.Now().Truncate(24*time.Hour))
}

// ---- record-level rules (IDOR protection) --------------------------------
// Every authenticated user with tasks:read sees all non-archived tasks (one
// internal team). Changing a task additionally requires a relationship to it.

func CanEdit(p *rbac.Principal, t *Task) bool {
	if !p.Can(rbac.TasksUpdate) {
		return false
	}
	return p.Can(rbac.ProjectsManage) || t.ReporterID == p.ID || (t.AssigneeID != nil && *t.AssigneeID == p.ID)
}

func CanDelete(p *rbac.Principal, t *Task) bool {
	return p.Can(rbac.TasksDelete) && (p.Can(rbac.ProjectsManage) || t.ReporterID == p.ID)
}

// CanSetAssignee: assigning to yourself or leaving it unchanged needs no extra
// permission; anything else needs tasks:assign.
func CanSetAssignee(p *rbac.Principal, old, next *uuid.UUID) bool {
	if sameID(old, next) || (next != nil && *next == p.ID) {
		return true
	}
	return p.Can(rbac.TasksAssign)
}

func sameID(a, b *uuid.UUID) bool {
	return (a == nil && b == nil) || (a != nil && b != nil && *a == *b)
}

// ---- store ----------------------------------------------------------------

type Store struct{ Pool *pgxpool.Pool }

const selectTask = `
SELECT t.id, t.project_id, p.name AS project_name, t.title, t.description, t.status, t.priority,
       t.assignee_id, COALESCE(NULLIF(a.full_name, ''), a.username) AS assignee_name,
       t.reporter_id, COALESCE(NULLIF(r.full_name, ''), r.username) AS reporter_name,
       t.due_date, t.labels, t.created_at, t.updated_at
FROM tasks t
LEFT JOIN projects p ON p.id = t.project_id
LEFT JOIN users a ON a.id = t.assignee_id
JOIN users r ON r.id = t.reporter_id
WHERE t.deleted_at IS NULL`

type Filter struct {
	Status   string `validate:"omitempty,oneof=Todo 'In Progress' 'In Review' Blocked Done"`
	Priority string `validate:"omitempty,oneof=Low Medium High Critical"`
	Assignee string `validate:"omitempty,uuid|oneof=me none"`
	Project  string `validate:"omitempty,uuid"`
	Due      string `validate:"omitempty,oneof=overdue week none"`
	Q        string `validate:"max=100"`
	Sort     string `validate:"omitempty,oneof=updated created due priority title status"`
	Dir      string `validate:"omitempty,oneof=asc desc"`
}

var sortCols = map[string]string{
	"updated":  "t.updated_at",
	"created":  "t.created_at",
	"due":      "t.due_date",
	"title":    "lower(t.title)",
	"priority": "array_position(ARRAY['Low','Medium','High','Critical'], t.priority)",
	"status":   "array_position(ARRAY['Todo','In Progress','In Review','Blocked','Done'], t.status)",
}

// List applies a validated Filter. Only fixed SQL fragments are concatenated;
// all user values are bound parameters.
func (s *Store) List(ctx context.Context, f Filter, me uuid.UUID) ([]Task, error) {
	var (
		sb   strings.Builder
		args []any
	)
	arg := func(v any) string { args = append(args, v); return fmt.Sprintf("$%d", len(args)) }
	sb.WriteString(selectTask)
	if f.Status != "" {
		sb.WriteString(" AND t.status = " + arg(f.Status))
	}
	if f.Priority != "" {
		sb.WriteString(" AND t.priority = " + arg(f.Priority))
	}
	switch f.Assignee {
	case "":
	case "me":
		sb.WriteString(" AND t.assignee_id = " + arg(me))
	case "none":
		sb.WriteString(" AND t.assignee_id IS NULL")
	default:
		sb.WriteString(" AND t.assignee_id = " + arg(f.Assignee))
	}
	if f.Project != "" {
		sb.WriteString(" AND t.project_id = " + arg(f.Project))
	}
	switch f.Due {
	case "overdue":
		sb.WriteString(" AND t.due_date < CURRENT_DATE AND t.status <> 'Done'")
	case "week":
		sb.WriteString(" AND t.due_date BETWEEN CURRENT_DATE AND CURRENT_DATE + 7")
	case "none":
		sb.WriteString(" AND t.due_date IS NULL")
	}
	if q := strings.TrimSpace(f.Q); q != "" {
		like := "%" + strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(q) + "%"
		p := arg(like)
		sb.WriteString(" AND (t.title ILIKE " + p + " OR t.description ILIKE " + p +
			" OR " + arg(strings.ToLower(q)) + " = ANY(t.labels))")
	}
	col, ok := sortCols[f.Sort]
	if !ok {
		col = sortCols["updated"]
	}
	dir := "DESC"
	if f.Dir == "asc" {
		dir = "ASC"
	}
	sb.WriteString(" ORDER BY " + col + " " + dir + " NULLS LAST, t.id LIMIT 500") // shortcut: no pagination, add it past ~500 open tasks

	rows, err := s.Pool.Query(ctx, sb.String(), args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByName[Task])
}

func (s *Store) Get(ctx context.Context, id uuid.UUID) (*Task, error) {
	rows, err := s.Pool.Query(ctx, selectTask+" AND t.id = $1", id)
	if err != nil {
		return nil, err
	}
	t, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByName[Task])
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &t, err
}

type Input struct {
	Title       string
	Description string
	Status      string
	Priority    string
	AssigneeID  *uuid.UUID
	ProjectID   *uuid.UUID
	DueDate     *time.Time
	Labels      []string
}

func (s *Store) Create(ctx context.Context, actor *rbac.Principal, in Input) (uuid.UUID, error) {
	if !CanSetAssignee(actor, nil, in.AssigneeID) {
		return uuid.Nil, ErrForbidden
	}
	var id uuid.UUID
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		if err := checkRefs(ctx, tx, in); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx,
			`INSERT INTO tasks (title, description, status, priority, assignee_id, project_id, due_date, labels, reporter_id)
			 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING id`,
			in.Title, in.Description, in.Status, in.Priority, in.AssigneeID, in.ProjectID, in.DueDate, in.Labels, actor.ID).
			Scan(&id); err != nil {
			return err
		}
		if in.AssigneeID != nil {
			if err := notify(ctx, tx, actor.ID, id, "assigned", []string{in.AssigneeID.String()}, nil); err != nil {
				return err
			}
		}
		return audit.Log(ctx, tx, audit.Entry{ActorID: &actor.ID, Action: "created", TargetType: "task", TargetID: id.String()})
	})
	return id, err
}

var ErrBadReference = errors.New("assignee or project does not exist")

// checkRefs rejects inactive assignees and unknown projects.
func checkRefs(ctx context.Context, tx pgx.Tx, in Input) error {
	var ok bool
	err := tx.QueryRow(ctx,
		`SELECT ($1::uuid IS NULL OR EXISTS (SELECT 1 FROM users WHERE id = $1 AND is_active))
		    AND ($2::uuid IS NULL OR EXISTS (SELECT 1 FROM projects WHERE id = $2))`,
		in.AssigneeID, in.ProjectID).Scan(&ok)
	if err != nil {
		return err
	}
	if !ok {
		return ErrBadReference
	}
	return nil
}

// Update applies in to the task, enforcing record-level rules and recording a field diff.
func (s *Store) Update(ctx context.Context, actor *rbac.Principal, id uuid.UUID, in Input) error {
	return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		old, err := s.lockForChange(ctx, tx, actor, id)
		if err != nil {
			return err
		}
		if !CanSetAssignee(actor, old.AssigneeID, in.AssigneeID) {
			return ErrForbidden
		}
		if err := checkRefs(ctx, tx, in); err != nil {
			return err
		}
		changes := diff(old, in)
		if len(changes) == 0 {
			return nil
		}
		if _, err := tx.Exec(ctx,
			`UPDATE tasks SET title=$2, description=$3, status=$4, priority=$5, assignee_id=$6, project_id=$7,
			        due_date=$8, labels=$9, updated_at=now() WHERE id=$1`,
			id, in.Title, in.Description, in.Status, in.Priority, in.AssigneeID, in.ProjectID, in.DueDate, in.Labels); err != nil {
			return err
		}
		if in.AssigneeID != nil && !sameID(old.AssigneeID, in.AssigneeID) {
			if err := notify(ctx, tx, actor.ID, id, "assigned", []string{in.AssigneeID.String()}, nil); err != nil {
				return err
			}
		}
		return audit.Log(ctx, tx, audit.Entry{ActorID: &actor.ID, Action: "updated", TargetType: "task",
			TargetID: id.String(), Meta: map[string]any{"changes": changes}})
	})
}

func (s *Store) SetStatus(ctx context.Context, actor *rbac.Principal, id uuid.UUID, status string) error {
	return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		old, err := s.lockForChange(ctx, tx, actor, id)
		if err != nil {
			return err
		}
		if old.Status == status {
			return nil
		}
		if _, err := tx.Exec(ctx, `UPDATE tasks SET status=$2, updated_at=now() WHERE id=$1`, id, status); err != nil {
			return err
		}
		return audit.Log(ctx, tx, audit.Entry{ActorID: &actor.ID, Action: "updated", TargetType: "task", TargetID: id.String(),
			Meta: map[string]any{"changes": []audit.Change{{Field: "status", From: old.Status, To: status}}}})
	})
}

func (s *Store) Archive(ctx context.Context, actor *rbac.Principal, id uuid.UUID) error {
	return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		t, err := s.getTx(ctx, tx, id, true)
		if err != nil {
			return err
		}
		if !CanDelete(actor, t) {
			return ErrForbidden
		}
		if _, err := tx.Exec(ctx, `UPDATE tasks SET deleted_at=now(), updated_at=now() WHERE id=$1`, id); err != nil {
			return err
		}
		return audit.Log(ctx, tx, audit.Entry{ActorID: &actor.ID, Action: "archived", TargetType: "task", TargetID: id.String()})
	})
}

func (s *Store) lockForChange(ctx context.Context, tx pgx.Tx, actor *rbac.Principal, id uuid.UUID) (*Task, error) {
	t, err := s.getTx(ctx, tx, id, true)
	if err != nil {
		return nil, err
	}
	if !CanEdit(actor, t) {
		return nil, ErrForbidden
	}
	return t, nil
}

func (s *Store) getTx(ctx context.Context, tx pgx.Tx, id uuid.UUID, lock bool) (*Task, error) {
	if lock {
		if _, err := tx.Exec(ctx, `SELECT 1 FROM tasks WHERE id = $1 FOR UPDATE`, id); err != nil {
			return nil, err
		}
	}
	rows, err := tx.Query(ctx, selectTask+" AND t.id = $1", id)
	if err != nil {
		return nil, err
	}
	t, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByName[Task])
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &t, err
}

func diff(old *Task, in Input) []audit.Change {
	var c []audit.Change
	add := func(field, from, to string) {
		if from != to {
			c = append(c, audit.Change{Field: field, From: from, To: to})
		}
	}
	add("title", old.Title, in.Title)
	if old.Description != in.Description {
		c = append(c, audit.Change{Field: "description", From: "…", To: "(edited)"})
	}
	add("status", old.Status, in.Status)
	add("priority", old.Priority, in.Priority)
	add("assignee", idStr(old.AssigneeID), idStr(in.AssigneeID))
	add("project", idStr(old.ProjectID), idStr(in.ProjectID))
	add("due_date", dateStr(old.DueDate), dateStr(in.DueDate))
	add("labels", strings.Join(old.Labels, ", "), strings.Join(in.Labels, ", "))
	return c
}

func idStr(id *uuid.UUID) string {
	if id == nil {
		return ""
	}
	return id.String()
}

func dateStr(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.Format("2006-01-02")
}

// ---- comments ---------------------------------------------------------------

type Comment struct {
	ID         uuid.UUID `db:"id"`
	AuthorName string    `db:"author_name"`
	Body       string    `db:"body"`
	CreatedAt  time.Time `db:"created_at"`
}

func (s *Store) Comments(ctx context.Context, taskID uuid.UUID) ([]Comment, error) {
	rows, err := s.Pool.Query(ctx,
		`SELECT c.id, COALESCE(NULLIF(u.full_name, ''), u.username) AS author_name, c.body, c.created_at
		 FROM task_comments c JOIN users u ON u.id = c.author_id
		 WHERE c.task_id = $1 ORDER BY c.created_at`, taskID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByName[Comment])
}

func (s *Store) AddComment(ctx context.Context, actor *rbac.Principal, taskID uuid.UUID, body string) error {
	return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		if _, err := s.getTx(ctx, tx, taskID, false); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO task_comments (task_id, author_id, body) VALUES ($1, $2, $3)`,
			taskID, actor.ID, body); err != nil {
			return err
		}
		if err := notify(ctx, tx, actor.ID, taskID, "mentioned", nil, ParseMentions(body)); err != nil {
			return err
		}
		return audit.Log(ctx, tx, audit.Entry{ActorID: &actor.ID, Action: "commented", TargetType: "task", TargetID: taskID.String()})
	})
}

func (s *Store) Activity(ctx context.Context, taskID uuid.UUID) ([]audit.Activity, error) {
	return audit.ForTarget(ctx, s.Pool, "task", taskID.String())
}

// ---- dashboard ------------------------------------------------------------

type Stats struct {
	ByStatus map[string]int
	Overdue  int
	Mine     int
}

func (s *Store) Stats(ctx context.Context, me uuid.UUID) (Stats, error) {
	st := Stats{ByStatus: map[string]int{}}
	rows, err := s.Pool.Query(ctx, `SELECT status, count(*)::int FROM tasks WHERE deleted_at IS NULL GROUP BY status`)
	if err != nil {
		return st, err
	}
	defer rows.Close()
	for rows.Next() {
		var k string
		var n int
		if err := rows.Scan(&k, &n); err != nil {
			return st, err
		}
		st.ByStatus[k] = n
	}
	if err := rows.Err(); err != nil {
		return st, err
	}
	err = s.Pool.QueryRow(ctx,
		`SELECT count(*) FILTER (WHERE due_date < CURRENT_DATE AND status <> 'Done'),
		        count(*) FILTER (WHERE assignee_id = $1 AND status <> 'Done')
		 FROM tasks WHERE deleted_at IS NULL`, me).Scan(&st.Overdue, &st.Mine)
	return st, err
}

// ---- projects ---------------------------------------------------------------

type Project struct {
	ID          uuid.UUID `db:"id"`
	Name        string    `db:"name"`
	Description string    `db:"description"`
	TaskCount   int       `db:"task_count"`
}

func (s *Store) Projects(ctx context.Context) ([]Project, error) {
	rows, err := s.Pool.Query(ctx,
		`SELECT p.id, p.name, p.description, count(t.id)::int AS task_count
		 FROM projects p LEFT JOIN tasks t ON t.project_id = p.id AND t.deleted_at IS NULL
		 GROUP BY p.id ORDER BY p.name`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByName[Project])
}

var ErrDuplicate = errors.New("a project with that name already exists")

func (s *Store) CreateProject(ctx context.Context, actor *rbac.Principal, name, desc string) error {
	return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		var id uuid.UUID
		err := tx.QueryRow(ctx,
			`INSERT INTO projects (name, description) VALUES ($1, $2) ON CONFLICT (name) DO NOTHING RETURNING id`,
			name, desc).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrDuplicate
		}
		if err != nil {
			return err
		}
		return audit.Log(ctx, tx, audit.Entry{ActorID: &actor.ID, Action: "project_created", TargetType: "project",
			TargetID: id.String(), Meta: map[string]any{"name": name}})
	})
}
