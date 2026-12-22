-- ANALYZE, which autovacuum also runs, copies sample values of every column into
-- pg_statistic. For sealed values and locked keys the samples are of no use to the
-- planner, and they outlive the values they were copied from. So sample none, and
-- drop those that exist. A new sealed column needs the same;
-- TestSealedColumnsAreNeverSampled looks for one that is missing.
ALTER TABLE facts
    ALTER COLUMN content_enc SET STATISTICS 0,
    ALTER COLUMN summary_enc SET STATISTICS 0,
    ALTER COLUMN embedding_enc SET STATISTICS 0;
ALTER TABLE staged_diffs ALTER COLUMN content_enc SET STATISTICS 0;
ALTER TABLE grant_requests ALTER COLUMN justification_enc SET STATISTICS 0;
ALTER TABLE reviewer_tokens ALTER COLUMN totp_secret_enc SET STATISTICS 0;
ALTER TABLE data_keys ALTER COLUMN wrapped_key SET STATISTICS 0;
ALTER TABLE kek_wrappings ALTER COLUMN wrapped_key SET STATISTICS 0;

SELECT pg_clear_attribute_stats(current_schema()::text, t, c, false)
FROM (VALUES
    ('facts', 'content_enc'),
    ('facts', 'summary_enc'),
    ('facts', 'embedding_enc'),
    ('staged_diffs', 'content_enc'),
    ('grant_requests', 'justification_enc'),
    ('reviewer_tokens', 'totp_secret_enc'),
    ('data_keys', 'wrapped_key'),
    ('kek_wrappings', 'wrapped_key')
) AS sealed (t, c);
