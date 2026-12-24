-- Whether the credentials of a source could delete backups: 'no', 'yes', or
-- '' if that cannot be told without trying.
ALTER TABLE sources ADD COLUMN can_delete TEXT NOT NULL DEFAULT '';
