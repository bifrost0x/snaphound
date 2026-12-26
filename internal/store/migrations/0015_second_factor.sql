-- The second factor of a sign-in: the sealed secret of an authenticator app.
-- It counts once totp_on is set, which the first right code does. totp_step
-- is the last period a code was taken for, so that no code works twice.
ALTER TABLE users ADD COLUMN totp BLOB;
ALTER TABLE users ADD COLUMN totp_on INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN totp_step INTEGER NOT NULL DEFAULT 0;
