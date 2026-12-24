-- One row for each time a tripwire stops chuvar (issue #84). apiserver does not
-- start while a row here has no acknowledged_at. Nothing writes one yet.
--
-- apiserver connects as chuvar_app, and that password can be the very thing that
-- was stolen. So the role can add a row and read them all, and that is it: it can
-- set neither the time nor the acknowledgement, and can change or delete nothing.
-- Acknowledging takes the owner's rights (cmd/migrate -acknowledge).
--
-- signal and detail are shown to the operator and may be logged: no address,
-- password or content belongs in them. The limits bound what one row can hold. Where
-- several are shown, each is cut shorter (internal/db/tripwire.go).
--
-- This file is run again on a database that has had the table before: by
-- cmd/migrate -acknowledge all, after setting the old table aside, and after a
-- rollback that kept it. So it must stay safe to repeat. A later migration that
-- changes the table has to change what -acknowledge all runs too
-- (internal/db/tripwire.go; a test compares the two), and its down file has to work
-- on a table without that change.
CREATE TABLE IF NOT EXISTS public.tripwire_events (
    id              UUID PRIMARY KEY DEFAULT uuidv7(),
    happened_at     TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    signal          TEXT NOT NULL CHECK (length(signal) BETWEEN 1 AND 100),
    detail          TEXT NOT NULL DEFAULT '' CHECK (length(detail) <= 1000),
    acknowledged_at TIMESTAMPTZ
);

REVOKE ALL ON public.tripwire_events FROM PUBLIC, chuvar_app CASCADE;
-- Default rights can reach these two. A server may lack them: chuvar runs without.
DO $$
DECLARE
    r text;
BEGIN
    FOR r IN SELECT rolname FROM pg_roles WHERE rolname IN ('chuvar_agent', 'chuvar_broker') LOOP
        EXECUTE format('REVOKE ALL ON public.tripwire_events FROM %I CASCADE', r);
    END LOOP;
END $$;
GRANT SELECT, INSERT (signal, detail) ON public.tripwire_events TO chuvar_app;
