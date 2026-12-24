-- Row security can hide rows even from the owner of a table, if somebody forced it on
-- the table and the owner is no superuser and lacks BYPASSRLS. chuvar never uses row
-- security. A migration that looks for rows before it decides then finds none, and gets
-- it wrong without an error.
--
-- 20260811110000_enrollment_latch_backfill is one: it would have left the latch unset
-- although devices were enrolled, and recovery alone would then open enrolment to anyone
-- with a token. So this lets the owner see the rows again, and repeats the backfill.
-- See that file for what counts as enrolled, and why.
--
-- The down file of 20261222120000_kek_wrappings is another: it drops the table if it looks
-- empty, and with it the only copies of the root key. So this does the same for that table,
-- and its own down file does it again, before a rollback gets there.
--
-- If a table belongs to somebody else, plain row security is enough to hide its rows. Then
-- this fails.
DO $$
DECLARE
    forced regclass;
BEGIN
    FOR forced IN SELECT oid FROM pg_class WHERE relforcerowsecurity AND oid IN (
        'public.reviewer_tokens'::regclass, 'public.webauthn_credentials'::regclass, 'public.enrollment_latch'::regclass,
        'public.kek_wrappings'::regclass)
    LOOP
        EXECUTE format('ALTER TABLE %s NO FORCE ROW LEVEL SECURITY', forced);
    END LOOP;

    -- Where rows are still hidden, reading gives an error now, not an empty table.
    SET LOCAL row_security = off;
    PERFORM FROM public.kek_wrappings LIMIT 1;
    INSERT INTO public.enrollment_latch (id)
    SELECT true
    WHERE EXISTS (SELECT 1 FROM public.reviewer_tokens WHERE totp_secret_enc IS NOT NULL)
       OR EXISTS (SELECT 1 FROM public.webauthn_credentials)
    ON CONFLICT (id) DO NOTHING;
END $$;
