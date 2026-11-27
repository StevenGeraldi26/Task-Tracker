// Package audit records security and task events in audit_logs.
package audit

import (
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"

	"task-tracker/internal/db"
)

type ipKey struct{}

// WithIP stores the client IP so Log can record it without threading it through every call.
func WithIP(ctx context.Context, ip string) context.Context {
	return context.WithValue(ctx, ipKey{}, ip)
}

func ipFrom(ctx context.Context) string {
	ip, _ := ctx.Value(ipKey{}).(string)
	return ip
}

type Entry struct {
	ActorID    *uuid.UUID
	Action     string
	TargetType string
	TargetID   string
	Meta       map[string]any
}

func Log(ctx context.Context, q db.DBTX, e Entry) error {
	if e.Meta == nil {
		e.Meta = map[string]any{}
	}
	meta, err := json.Marshal(e.Meta)
	if err != nil {
		return err
	}
	_, err = q.Exec(ctx,
		`INSERT INTO audit_logs (actor_id, action, target_type, target_id, metadata_json, ip_address)
		 VALUES ($1, $2, $3, $4, $5, $6)`,
		e.ActorID, e.Action, e.TargetType, e.TargetID, meta, ipFrom(ctx))
	return err
}

// Change is one field diff in a task activity entry.
type Change struct {
	Field string `json:"field"`
	From  string `json:"from"`
	To    string `json:"to"`
}

type Activity struct {
	Action    string
	ActorName string
	Changes   []Change
	CreatedAt time.Time
}

// ForTarget returns the history of one object, newest first.
func ForTarget(ctx context.Context, q db.DBTX, targetType, targetID string) ([]Activity, error) {
	rows, err := q.Query(ctx,
		`SELECT a.action, COALESCE(NULLIF(u.full_name, ''), u.username, 'system'), a.metadata_json, a.created_at
		 FROM audit_logs a LEFT JOIN users u ON u.id = a.actor_id
		 WHERE a.target_type = $1 AND a.target_id = $2
		 ORDER BY a.created_at DESC, a.id DESC LIMIT 200`, targetType, targetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Activity
	for rows.Next() {
		var a Activity
		var raw []byte
		if err := rows.Scan(&a.Action, &a.ActorName, &raw, &a.CreatedAt); err != nil {
			return nil, err
		}
		var meta struct {
			Changes []Change `json:"changes"`
		}
		_ = json.Unmarshal(raw, &meta) // metadata is written by us; a bad row just shows no diff
		a.Changes = meta.Changes
		out = append(out, a)
	}
	return out, rows.Err()
}
