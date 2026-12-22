-- Dropping a populated table would destroy the only copies of the root key, and
-- with it everything sealed. Going back is a restore from a backup taken before
-- `vault init`; see docs/operations.md.
--
-- The lock comes first: a `vault init` in progress has written keys that this check
-- could not see yet, and the drop would then wait for it and destroy them.
DO $$
BEGIN
    LOCK TABLE kek_wrappings IN ACCESS EXCLUSIVE MODE;
    IF EXISTS (SELECT 1 FROM kek_wrappings) THEN
        RAISE EXCEPTION 'cannot roll back 20261222120000_kek_wrappings: the vault is initialised, and dropping this table would destroy the root key and everything sealed under it. Restore a backup taken before `vault init` instead; see docs/operations.md, "The master key".';
    END IF;
END $$;

DROP TABLE kek_wrappings;

GRANT DELETE ON data_keys TO chuvar_app;
