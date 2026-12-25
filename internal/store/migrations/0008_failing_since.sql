-- When a channel refused a message for the first time since it last accepted
-- one, 0 while it works.
ALTER TABLE channels ADD COLUMN failing_since INTEGER NOT NULL DEFAULT 0;
UPDATE channels SET failing_since = coalesce(last_ok_at, created_at) WHERE last_error <> '';
