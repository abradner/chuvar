-- Rolling back further comes to 20261222120000_kek_wrappings, which drops the table if it
-- looks empty, and with it the only copies of the root key. Row security can make it look
-- empty (see the up file). If somebody forced it since then, this lets the owner see the
-- rows again, and that file then refuses by itself.
--
-- It refuses only if that was not enough, because the table belongs to somebody else. To
-- refuse is the weaker way: a failed rollback marks the schema dirty at the version before,
-- and whoever then uses "force" with that version is past this file.
--
-- The latch stays as it is: a device was enrolled, whatever the version.
DO $$
BEGIN
    IF (SELECT relforcerowsecurity FROM pg_class WHERE oid = 'public.kek_wrappings'::regclass) THEN
        ALTER TABLE public.kek_wrappings NO FORCE ROW LEVEL SECURITY;
    END IF;
    SET LOCAL row_security = off;
    PERFORM FROM public.kek_wrappings LIMIT 1;
END $$;
