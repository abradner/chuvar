-- apiserver never deletes a reviewer device, moves one factor's data onto
-- another, or clears the enrolment latch. Its role could do all three, through
-- the blanket grant in least_privilege_roles. The latch exists so that losing
-- or clearing every factor does not by itself let the next bearer token enrol
-- without one, and that only holds if the service cannot clear it either.
--
-- What is left is what the queries use. totp_secret_enc stays writable because
-- `vault init` binds secrets sealed by older versions to their rows; a sealed
-- value moved to another row does not open (custody.Binding).
--
-- The break-glass recovery in docs/operations.md runs as the owner, which keeps
-- its rights. So does a superuser. And this role still adds devices and
-- writes grants, so this does not stop someone who holds apiserver's database
-- password from giving themselves authority; detecting that is issue #84.
REVOKE UPDATE, DELETE ON enrollment_latch, reviewer_tokens, webauthn_credentials FROM chuvar_app;
GRANT UPDATE (last_used_at, revoked_at, totp_secret_enc) ON reviewer_tokens TO chuvar_app;
GRANT UPDATE (sign_count, last_used_at, clone_warning_at, revoked_at) ON webauthn_credentials TO chuvar_app;
