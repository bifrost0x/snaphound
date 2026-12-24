-- A rule with a feed is downloaded and kept up to date by the service. It
-- exists only after an administrator has asked for it.
ALTER TABLE rules ADD COLUMN feed TEXT NOT NULL DEFAULT '';
ALTER TABLE rules ADD COLUMN checked_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE rules ADD COLUMN feed_error TEXT NOT NULL DEFAULT '';
CREATE UNIQUE INDEX rules_feed ON rules (feed) WHERE feed <> '';
