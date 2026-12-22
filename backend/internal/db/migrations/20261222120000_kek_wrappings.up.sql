-- Adds one level to the envelope (issues #85 and #88). Until now the custody
-- key wrapped the data keys directly, so there was exactly one key that could
-- open them, no way to replace it, and nothing to fall back on if it was lost.
-- Now a random root key wraps the data keys, and each row here is that root key
-- wrapped by one factor. Any single live row's factor opens the vault.
--
-- What a reader of this table gets: how many factors there are, their kind,
-- label and dates. Not the keys: a custody key never enters the database, and a
-- recovery phrase is 160 random bits, so guessing it against a stolen copy is
-- hopeless. For that reason no factor chosen by a person may ever wrap a row
-- here (docs/decisions.md, 2026-12-22, decision 2).
--
-- This migration converts nothing: it cannot, because the keys never pass
-- through SQL (AGENTS.md §3.5). `vault init` does, and apiserver refuses to
-- start until it has run.
CREATE TABLE kek_wrappings (
    -- No default. The wrapped key is sealed for this id (custody.Binding), so
    -- the writer has to know it before it can insert.
    id          UUID PRIMARY KEY,
    kind        TEXT NOT NULL CHECK (kind IN ('custody', 'recovery')),
    label       TEXT NOT NULL,
    wrapped_key BYTEA,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    retired_at  TIMESTAMPTZ,
    -- Retiring clears the key and keeps the row: the history stays, and the
    -- retired factor no longer opens the live database.
    CHECK ((wrapped_key IS NULL) = (retired_at IS NOT NULL))
);

-- chuvar_app gets DML on every new table by default (least_privilege_roles).
-- Rows here are retired, never deleted. Deleting a data key loses whatever it
-- sealed, and nothing in the application does that either.
REVOKE DELETE ON kek_wrappings, data_keys FROM chuvar_app;
