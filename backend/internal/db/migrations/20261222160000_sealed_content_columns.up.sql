-- Sealed copies of the columns that hold what chuvar was told: facts, proposals,
-- and why an agent wants access. apiserver writes both the readable and the
-- sealed column from here on, and still reads the readable one, so rolling this
-- back loses nothing. The readable columns go in a later migration, once search
-- no longer needs them and older rows have been sealed too.
--
-- Each value is padded, then encrypted for its own table, column and row
-- (internal/store/sealed.go). Postgres never sees the key.
--
-- NULL in a content or justification column means the row has not been sealed
-- yet. In a sealed row, NULL in summary_enc or embedding_enc means there is no
-- summary or embedding, which someone reading the database can see.
ALTER TABLE facts
    ADD COLUMN content_enc   BYTEA,
    ADD COLUMN summary_enc   BYTEA,
    ADD COLUMN embedding_enc BYTEA;
ALTER TABLE staged_diffs ADD COLUMN content_enc BYTEA;
ALTER TABLE grant_requests ADD COLUMN justification_enc BYTEA;
