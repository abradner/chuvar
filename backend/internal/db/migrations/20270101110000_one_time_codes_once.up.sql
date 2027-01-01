-- A one-time code is valid for about 90 seconds. This is the half-minute step of the last one that a device used, so that neither that
-- code nor an earlier one works again. 0: none yet.
ALTER TABLE reviewer_tokens ADD COLUMN IF NOT EXISTS last_code_step BIGINT NOT NULL DEFAULT 0;
GRANT UPDATE (last_code_step) ON reviewer_tokens TO chuvar_app;
