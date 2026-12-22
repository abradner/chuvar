-- The rows are the record of suspected attacks, so a table that has any stays. An
-- older apiserver runs with it in place and doesn't look at it, and the up file
-- carries on with it. Refusing instead would mark the schema dirty, and then no
-- apiserver starts. For the same reason a table that cannot be read, or is not
-- there, is left as it is.
--
-- The lock comes first: an apiserver that is stopping may have written a row that
-- this check could not see yet, and the drop would then wait for it and destroy it.
DO $$
BEGIN
    LOCK TABLE public.tripwire_events IN ACCESS EXCLUSIVE MODE;
    IF NOT EXISTS (SELECT 1 FROM public.tripwire_events) THEN
        DROP TABLE public.tripwire_events;
    END IF;
EXCEPTION WHEN OTHERS THEN
    RAISE WARNING 'tripwire_events is left as it is: %', SQLERRM;
END $$;
