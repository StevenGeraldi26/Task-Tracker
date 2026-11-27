package tasks

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// mentionRe finds @username not preceded by a word character, so e-mail addresses don't match.
var mentionRe = regexp.MustCompile(`(?:^|[^a-z0-9_.@])@([a-z0-9][a-z0-9._-]{2,31})`)

// ParseMentions returns the distinct lower-cased usernames mentioned in a comment.
func ParseMentions(body string) []string {
	var out []string
	for _, m := range mentionRe.FindAllStringSubmatch(strings.ToLower(body), -1) {
		// "@john." at the end of a sentence: try both, the DB lookup keeps whichever exists
		for _, name := range []string{m[1], strings.TrimRight(m[1], "._-")} {
			if len(name) >= 3 && !slices.Contains(out, name) {
				out = append(out, name)
			}
		}
	}
	return out
}

// notify adds one notification per recipient who is active, can read tasks
// and is not the actor. Recipients are given by user ID and/or username.
func notify(ctx context.Context, tx pgx.Tx, actor, taskID uuid.UUID, kind string, userIDs, usernames []string) error {
	if len(userIDs) == 0 && len(usernames) == 0 {
		return nil
	}
	_, err := tx.Exec(ctx, `
		INSERT INTO notifications (user_id, actor_id, task_id, kind)
		SELECT u.id, $1, $2, $3 FROM users u
		WHERE (u.id::text = ANY($4::text[]) OR u.username = ANY($5::text[]))
		  AND u.is_active AND u.id <> $1 AND `+canReadTasks,
		actor, taskID, kind, userIDs, usernames)
	return err
}

// canReadTasks is true for user u when one of its roles is system-admin or grants tasks:read.
// Shared by notify and Mentionable so the @-suggestions list exactly who can be notified.
const canReadTasks = `EXISTS (SELECT 1 FROM user_roles ur JOIN roles r ON r.id = ur.role_id
	LEFT JOIN role_permissions rp ON rp.role_id = r.id
	LEFT JOIN permissions p ON p.id = rp.permission_id
	WHERE ur.user_id = u.id AND (r.is_system_admin OR p.code = 'tasks:read'))`

type Mentionable struct {
	Username string `db:"username" json:"username"`
	Name     string `db:"name" json:"name"`
}

// Mentionable returns up to limit users an @mention by `exclude` would notify whose
// username, or any word of whose full name, starts with prefix (lower-case, may be empty).
func (s *Store) Mentionable(ctx context.Context, exclude uuid.UUID, prefix string, limit int) ([]Mentionable, error) {
	like := strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(prefix)
	rows, err := s.Pool.Query(ctx, `
		SELECT u.username, COALESCE(NULLIF(u.full_name, ''), u.username) AS name FROM users u
		WHERE u.is_active AND u.id <> $1 AND `+canReadTasks+`
		  AND (u.username LIKE $2 || '%' OR lower(u.full_name) LIKE $2 || '%' OR lower(u.full_name) LIKE '% ' || $2 || '%')
		ORDER BY name LIMIT $3`, exclude, like, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByName[Mentionable])
}

type Notification struct {
	ID        uuid.UUID `db:"id"`
	Kind      string    `db:"kind"`
	ActorName string    `db:"actor_name"`
	TaskTitle string    `db:"task_title"`
	CreatedAt time.Time `db:"created_at"`
}

// Notifications returns the user's latest notifications and the total count.
// Notifications are deleted once opened or cleared, so every row is unread.
func (s *Store) Notifications(ctx context.Context, user uuid.UUID) ([]Notification, int, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT n.id, n.kind, COALESCE(NULLIF(a.full_name, ''), a.username, 'Someone') AS actor_name,
		       t.title AS task_title, n.created_at
		FROM notifications n
		JOIN tasks t ON t.id = n.task_id AND t.deleted_at IS NULL
		LEFT JOIN users a ON a.id = n.actor_id
		WHERE n.user_id = $1
		ORDER BY n.created_at DESC LIMIT 15`, user)
	if err != nil {
		return nil, 0, err
	}
	list, err := pgx.CollectRows(rows, pgx.RowToStructByName[Notification])
	if err != nil {
		return nil, 0, err
	}
	var unread int
	err = s.Pool.QueryRow(ctx, `
		SELECT count(*) FROM notifications n JOIN tasks t ON t.id = n.task_id AND t.deleted_at IS NULL
		WHERE n.user_id = $1`, user).Scan(&unread)
	return list, unread, err
}

// OpenNotification deletes one of the user's own notifications and returns its task.
// Scoped by user_id, so another user's notification ID is simply not found.
func (s *Store) OpenNotification(ctx context.Context, user, id uuid.UUID) (uuid.UUID, error) {
	var taskID uuid.UUID
	err := s.Pool.QueryRow(ctx,
		`DELETE FROM notifications WHERE id = $1 AND user_id = $2 RETURNING task_id`, id, user).Scan(&taskID)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, ErrNotFound
	}
	return taskID, err
}

func (s *Store) ClearNotifications(ctx context.Context, user uuid.UUID) error {
	_, err := s.Pool.Exec(ctx, `DELETE FROM notifications WHERE user_id = $1`, user)
	return err
}
