-- A hash list can be loaded from an address and kept up to date. feed_key
-- holds a request header for it, sealed.
ALTER TABLE rules ADD COLUMN feed_url TEXT NOT NULL DEFAULT '';
ALTER TABLE rules ADD COLUMN feed_key BLOB;
