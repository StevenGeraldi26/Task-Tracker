-- +goose Up
-- Notifications are now deleted when opened or cleared, so a read flag is never set.
DELETE FROM notifications WHERE read_at IS NOT NULL;
ALTER TABLE notifications DROP COLUMN read_at;

-- +goose Down
ALTER TABLE notifications ADD COLUMN read_at TIMESTAMPTZ;
