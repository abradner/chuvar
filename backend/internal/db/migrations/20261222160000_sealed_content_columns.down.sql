ALTER TABLE grant_requests DROP COLUMN justification_enc;
ALTER TABLE staged_diffs DROP COLUMN content_enc;
ALTER TABLE facts
    DROP COLUMN embedding_enc,
    DROP COLUMN summary_enc,
    DROP COLUMN content_enc;
