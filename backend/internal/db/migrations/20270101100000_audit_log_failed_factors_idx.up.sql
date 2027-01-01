-- apiserver looks here for the wrong second factors of one token, the first time that it checks one after a start. Without an index
-- it would read the whole last day, and anyone who can add entries could make that take as long as they like.
--
-- IF NOT EXISTS, because a migration runs again if the connection breaks before it is marked as done.
CREATE INDEX IF NOT EXISTS audit_log_failed_factors_idx ON audit_log ((detail->>'token_id'), (detail->>'factor'), created_at)
    WHERE event_type = 'second_factor_failed';
