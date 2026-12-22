-- `vault replace-keys` (issue #166) puts a new data key in the place of the old
-- one. A process that unlocked the vault before that still holds the old key, and
-- whatever it went on to seal could not be opened by anyone. So each data key has
-- an id, and a write that seals something first checks, in its own transaction,
-- that its key is still the one here (internal/store/sealed.go).
ALTER TABLE data_keys ADD COLUMN id UUID NOT NULL DEFAULT uuidv7();
