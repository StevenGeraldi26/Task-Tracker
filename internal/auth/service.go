package auth

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"task-tracker/internal/audit"
)

// ErrInvalidCredentials is the only error callers show users: unknown user,
// bad password, locked and inactive accounts all look the same from outside.
var ErrInvalidCredentials = errors.New("invalid username or password")

type Service struct {
	Pool        *pgxpool.Pool
	MaxAttempts int
	Lockout     time.Duration
	MinLength   int
	Now         func() time.Time
}

type LoginResult struct {
	UserID       uuid.UUID
	MustChange   bool
	SessionEpoch int
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Service) Authenticate(ctx context.Context, username, password string) (LoginResult, error) {
	var res LoginResult
	// Failure paths set denied and return nil so the counter/lockout/audit writes commit.
	denied := false
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		var (
			hash     string
			active   bool
			attempts int
			locked   *time.Time
		)
		err := tx.QueryRow(ctx,
			`SELECT id, password_hash, is_active, must_change_password, failed_login_attempts, locked_until, session_epoch
			 FROM users WHERE username = $1 FOR UPDATE`, username).
			Scan(&res.UserID, &hash, &active, &res.MustChange, &attempts, &locked, &res.SessionEpoch)
		if errors.Is(err, pgx.ErrNoRows) {
			burnDummyHash(password)
			_ = audit.Log(ctx, tx, audit.Entry{Action: "login_failed", TargetType: "user",
				Meta: map[string]any{"username": username, "reason": "unknown_user"}})
			denied = true
			return nil
		}
		if err != nil {
			return err
		}
		uid := res.UserID
		fail := func(reason string) error {
			_ = audit.Log(ctx, tx, audit.Entry{ActorID: &uid, Action: "login_failed", TargetType: "user",
				TargetID: uid.String(), Meta: map[string]any{"username": username, "reason": reason}})
			denied = true
			return nil
		}

		if locked != nil && locked.After(s.now()) {
			burnDummyHash(password)
			return fail("locked")
		}
		if !VerifyPassword(password, hash) {
			attempts++
			var lockUntil *time.Time
			if attempts >= s.MaxAttempts {
				t := s.now().Add(s.Lockout)
				lockUntil, attempts = &t, 0
				_ = audit.Log(ctx, tx, audit.Entry{ActorID: &uid, Action: "account_locked", TargetType: "user",
					TargetID: uid.String(), Meta: map[string]any{"until": t}})
			}
			if _, err := tx.Exec(ctx,
				`UPDATE users SET failed_login_attempts = $2, locked_until = $3 WHERE id = $1`,
				uid, attempts, lockUntil); err != nil {
				return err
			}
			return fail("bad_password")
		}
		if !active {
			return fail("inactive")
		}
		if _, err := tx.Exec(ctx,
			`UPDATE users SET failed_login_attempts = 0, locked_until = NULL WHERE id = $1`, uid); err != nil {
			return err
		}
		return audit.Log(ctx, tx, audit.Entry{ActorID: &uid, Action: "login_success", TargetType: "user", TargetID: uid.String()})
	})
	if err != nil {
		return LoginResult{}, err
	}
	if denied {
		return LoginResult{}, ErrInvalidCredentials
	}
	return res, nil
}

// ChangePassword verifies the current password, applies policy and bumps the
// session epoch (logging out other sessions). Returns the new epoch.
func (s *Service) ChangePassword(ctx context.Context, userID uuid.UUID, current, next string) (int, error) {
	if err := CheckPolicy(next, s.MinLength); err != nil {
		return 0, err
	}
	var epoch int
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		var hash string
		if err := tx.QueryRow(ctx, `SELECT password_hash FROM users WHERE id = $1 FOR UPDATE`, userID).Scan(&hash); err != nil {
			return err
		}
		if !VerifyPassword(current, hash) {
			return ErrInvalidCredentials
		}
		if current == next {
			return errors.Join(ErrWeakPassword, errors.New("new password must differ from the current one"))
		}
		newHash, err := HashPassword(next)
		if err != nil {
			return err
		}
		if err := tx.QueryRow(ctx,
			`UPDATE users SET password_hash = $2, must_change_password = FALSE, session_epoch = session_epoch + 1, updated_at = now()
			 WHERE id = $1 RETURNING session_epoch`, userID, newHash).Scan(&epoch); err != nil {
			return err
		}
		return audit.Log(ctx, tx, audit.Entry{ActorID: &userID, Action: "password_changed", TargetType: "user", TargetID: userID.String()})
	})
	return epoch, err
}
