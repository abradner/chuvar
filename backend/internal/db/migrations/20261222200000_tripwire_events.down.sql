-- The rows are the record of suspected attacks, so a table that has any stays. An
-- older apiserver runs with it in place and doesn't look at it, and the up file
-- carries on with it. Refusing instead would mark the schema dirty, and then no
-- apiserver starts. For the same reason a table that cannot be read, or is not
-- there, is left as it is.
--
-- The lock comes first: an apiserver that is stopping may have written a row that
-- this check could not see yet, and the drop would then wait for it and destroy it.
--
-- With row_security off, Postgres refuses to read a table whose policies would hide
-- rows. With it on, the table would only look empty.
--
-- At another isolation level than read committed, the check would not see a row that
-- was committed while it waited for the lock.
DO $$
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'the isolation level is %', current_setting('transaction_isolation');
    END IF;
    LOCK TABLE public.tripwire_events IN ACCESS EXCLUSIVE MODE;
    SET LOCAL row_security = off;
    IF NOT EXISTS (SELECT 1 FROM public.tripwire_events) THEN
        DROP TABLE public.tripwire_events;
    END IF;
EXCEPTION WHEN OTHERS THEN
    RAISE WARNING 'tripwire_events is left as it is: %', SQLERRM;
END $$;
