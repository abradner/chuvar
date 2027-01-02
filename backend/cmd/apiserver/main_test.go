package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/abradner/chuvar/backend/internal/custody"
	"github.com/abradner/chuvar/backend/internal/db"
	"github.com/abradner/chuvar/backend/internal/store"
	"github.com/abradner/chuvar/backend/internal/store/storetest"
)

func testStore(t *testing.T) *store.Store {
	t.Helper()
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		t.Skip("DATABASE_URL not set; skipping apiserver integration tests")
	}
	if err := db.Migrate(url); err != nil {
		t.Fatalf("db.Migrate() error = %v", err)
	}
	ctx := context.Background()
	pool, err := db.Open(ctx, url)
	if err != nil {
		t.Fatalf("db.Open() error = %v", err)
	}
	t.Cleanup(pool.Close)
	// enrollment_latch is included alongside the factor tables: several tests
	// in this file (TestWarnIfNoEnrolledDevice_*) depend on its exact state,
	// and the latch is never truncated automatically by the schema (it's
	// meant to survive a factor reset — see the enrollment_latch migration),
	// so a prior test's enrollment would otherwise leak into this one via a
	// row TRUNCATE never used to touch.
	if _, err := pool.Exec(ctx, `TRUNCATE reviewer_tokens, webauthn_credentials, webauthn_challenges, data_keys, enrollment_latch, kek_wrappings, facts, staged_diffs, grant_requests CASCADE`); err != nil {
		t.Fatalf("truncating tables: %v", err)
	}
	// Afterwards too: the kek_wrappings down migration refuses to run while the
	// table has rows, and internal/db's tests step it back.
	t.Cleanup(func() {
		if _, err := pool.Exec(ctx, `TRUNCATE kek_wrappings`); err != nil {
			t.Errorf("clearing kek_wrappings: %v", err)
		}
	})
	return storetest.Sealed(t, pool)
}

// clearAllFactors runs the documented break-glass recovery's factor-clearing
// step (docs/operations.md) directly against a scratch connection: null every
// TOTP secret and delete every passkey — the same technique
// store/enrollment_latch_test.go's clearAllFactors uses, reimplemented here
// since testStore (above) only returns the *store.Store, not its pool.
func clearAllFactors(t *testing.T, ctx context.Context) {
	t.Helper()
	pool, err := db.Open(ctx, os.Getenv("DATABASE_URL"))
	if err != nil {
		t.Fatalf("db.Open() error = %v", err)
	}
	defer pool.Close()
	if _, err := pool.Exec(ctx, `UPDATE reviewer_tokens SET totp_secret_enc = NULL`); err != nil {
		t.Fatalf("clearing totp secrets: %v", err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM webauthn_credentials`); err != nil {
		t.Fatalf("deleting webauthn credentials: %v", err)
	}
}

func TestWarnIfNoEnrolledDevice_SucceedsInBothStates(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()

	// Zero enrolled, latch unset: this is the one state createToken actually
	// accepts a bearer token alone in, so the warning must fire. Never fails
	// boot either way — refusing to start would break every pre-TOTP-migration
	// deployment on upgrade, turning a security gap into an outage.
	warned, err := warnIfNoEnrolledDevice(ctx, st)
	if err != nil {
		t.Fatalf("warnIfNoEnrolledDevice() with no enrolled device: error = %v, want nil (warn, don't fail boot)", err)
	}
	if !warned {
		t.Error("warnIfNoEnrolledDevice() with no enrolled device and no latch = false, want true (this is exactly the state createToken accepts a bearer token alone in)")
	}

	if _, err := st.CreateReviewerToken(ctx, "device-a", "plaintext-a", "JBSWY3DPEHPK3PXP", store.AuthenticatedReviewer{Label: "test"}); err != nil {
		t.Fatalf("CreateReviewerToken() error = %v", err)
	}
	warned, err = warnIfNoEnrolledDevice(ctx, st)
	if err != nil {
		t.Fatalf("warnIfNoEnrolledDevice() with an enrolled device: error = %v, want nil", err)
	}
	if warned {
		t.Error("warnIfNoEnrolledDevice() with an enrolled device (nonzero count) = true, want false")
	}
}

// TestWarnIfNoEnrolledDevice_ConsultsTheDurableLatch is the P2 regression
// test: an earlier version of this function checked only the two live
// ever-enrolled counts, never the durable latch createToken's real gate also
// ORs in. That made the warning both factually wrong and actively misleading
// in exactly the state the documented break-glass recovery leaves behind
// after its Step 1 (docs/operations.md): every factor row cleared (both
// counts zero) but the latch deliberately still set, pending the operator's
// separate Step 2. In that state createToken still refuses a factorless
// bearer token — the count-only warning would nonetheless have logged
// "POST /api/tokens currently accepts a bearer token alone" (false) and told
// the operator to "enrol one now" via a call that cannot succeed without a
// factor to prove (also false, since Step 2 hasn't run).
func TestWarnIfNoEnrolledDevice_ConsultsTheDurableLatch(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()

	// Enroll a device (sets the latch), then simulate break-glass recovery's
	// Step 1 only — clear the factor rows directly, the same technique
	// store/enrollment_latch_test.go's clearAllFactors uses, and deliberately
	// do NOT reset the latch (that's the separate, hand-run Step 2).
	if _, err := st.CreateReviewerToken(ctx, "device-a", "plaintext-a", "JBSWY3DPEHPK3PXP", store.AuthenticatedReviewer{Label: "test"}); err != nil {
		t.Fatalf("CreateReviewerToken() error = %v", err)
	}
	clearAllFactors(t, ctx)

	latched, err := st.EnrollmentLatchSet(ctx)
	if err != nil {
		t.Fatalf("EnrollmentLatchSet() error = %v", err)
	}
	if !latched {
		t.Fatal("latch should still be set after clearing factor rows alone (Step 1 without Step 2)")
	}

	warned, err := warnIfNoEnrolledDevice(ctx, st)
	if err != nil {
		t.Fatalf("warnIfNoEnrolledDevice() error = %v", err)
	}
	if warned {
		t.Error("warnIfNoEnrolledDevice() with both counts zero but the latch still set = true, want false " +
			"(createToken still refuses a factorless bearer token here — warning would be both false and misleading)")
	}
}

func TestBootstrapReviewerToken_CreatesFirstTokenWhenNoneExist(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()

	t.Setenv("REVIEWER_BOOTSTRAP_TOKEN", "test-bootstrap-value")
	if err := bootstrapReviewerToken(ctx, st); err != nil {
		t.Fatalf("bootstrapReviewerToken() error = %v", err)
	}

	reviewer, ok, err := st.AuthenticateReviewerToken(ctx, "test-bootstrap-value")
	if err != nil {
		t.Fatalf("AuthenticateReviewerToken() error = %v", err)
	}
	if !ok || reviewer.Label != "bootstrap" {
		t.Fatalf("AuthenticateReviewerToken() = (%q, %v), want (bootstrap, true)", reviewer.Label, ok)
	}
}

func TestBootstrapReviewerToken_MissingEnvVarIsBootError(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()

	os.Unsetenv("REVIEWER_BOOTSTRAP_TOKEN")
	if err := bootstrapReviewerToken(ctx, st); err == nil {
		t.Fatal("bootstrapReviewerToken() with no REVIEWER_BOOTSTRAP_TOKEN and no existing tokens: want an error, got nil")
	}
}

func TestBootstrapReviewerToken_SkipsWhenActiveTokenExists(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()

	if _, err := st.CreateReviewerToken(ctx, "already-here", "some-other-value", "", store.AuthenticatedReviewer{Label: "test"}); err != nil {
		t.Fatalf("CreateReviewerToken() error = %v", err)
	}

	os.Unsetenv("REVIEWER_BOOTSTRAP_TOKEN") // must not be required once a token exists
	if err := bootstrapReviewerToken(ctx, st); err != nil {
		t.Fatalf("bootstrapReviewerToken() with an existing active token error = %v, want nil (env var not required)", err)
	}
}

// TestBootstrapReviewerToken_ReusableAfterFullRevocation is the regression
// test for the review finding (Codex P1): the documented break-glass
// recovery path — restart with the same REVIEWER_BOOTSTRAP_TOKEN after every
// token got revoked — used to fail on the revoked row's still-live global
// UNIQUE(token_hash) constraint. It must now succeed.
func TestBootstrapReviewerToken_ReusableAfterFullRevocation(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()

	t.Setenv("REVIEWER_BOOTSTRAP_TOKEN", "break-glass-value")
	if err := bootstrapReviewerToken(ctx, st); err != nil {
		t.Fatalf("initial bootstrapReviewerToken() error = %v", err)
	}

	tokens, err := st.ListReviewerTokens(ctx)
	if err != nil {
		t.Fatalf("ListReviewerTokens() error = %v", err)
	}
	if len(tokens) != 1 {
		t.Fatalf("ListReviewerTokens() = %d tokens, want 1", len(tokens))
	}
	if err := st.RevokeReviewerToken(ctx, tokens[0].ID, store.AuthenticatedReviewer{Label: "test"}); err != nil {
		t.Fatalf("RevokeReviewerToken() error = %v", err)
	}

	// Simulate a restart with the exact same env var value, per the doc
	// comment's documented recovery flow.
	if err := bootstrapReviewerToken(ctx, st); err != nil {
		t.Fatalf("bootstrapReviewerToken() after full revocation, same token value: error = %v, want nil (break-glass recovery must work)", err)
	}

	reviewer, ok, err := st.AuthenticateReviewerToken(ctx, "break-glass-value")
	if err != nil {
		t.Fatalf("AuthenticateReviewerToken() error = %v", err)
	}
	if !ok || reviewer.Label != "bootstrap" {
		t.Fatalf("AuthenticateReviewerToken() after re-bootstrap = (%q, %v), want (bootstrap, true)", reviewer.Label, ok)
	}
}

func TestNewWebAuthn_DerivesRPIDFromOrigin(t *testing.T) {
	os.Unsetenv("WEBAUTHN_RP_ID")
	os.Unsetenv("WEBAUTHN_RP_DISPLAY_NAME")

	wa, err := newWebAuthn("http://localhost:5173")
	if err != nil {
		t.Fatalf("newWebAuthn() error = %v", err)
	}
	if wa.Config.RPID != "localhost" {
		t.Errorf("RPID = %q, want %q", wa.Config.RPID, "localhost")
	}
	if len(wa.Config.RPOrigins) != 1 || wa.Config.RPOrigins[0] != "http://localhost:5173" {
		t.Errorf("RPOrigins = %v, want [http://localhost:5173]", wa.Config.RPOrigins)
	}
	if wa.Config.RPDisplayName != "Chuvar" {
		t.Errorf("RPDisplayName = %q, want the default %q", wa.Config.RPDisplayName, "Chuvar")
	}
}

func TestNewWebAuthn_EnvOverridesTakePriority(t *testing.T) {
	t.Setenv("WEBAUTHN_RP_ID", "chuvar.example.com")
	t.Setenv("WEBAUTHN_RP_DISPLAY_NAME", "Custom Deployment")

	wa, err := newWebAuthn("https://app.example.com")
	if err != nil {
		t.Fatalf("newWebAuthn() error = %v", err)
	}
	if wa.Config.RPID != "chuvar.example.com" {
		t.Errorf("RPID = %q, want the WEBAUTHN_RP_ID override %q", wa.Config.RPID, "chuvar.example.com")
	}
	if wa.Config.RPDisplayName != "Custom Deployment" {
		t.Errorf("RPDisplayName = %q, want the WEBAUTHN_RP_DISPLAY_NAME override", wa.Config.RPDisplayName)
	}
}

func TestNewWebAuthn_OriginWithNoHostIsABootError(t *testing.T) {
	os.Unsetenv("WEBAUTHN_RP_ID")

	if _, err := newWebAuthn("not-a-url-at-all"); err == nil {
		t.Fatal("newWebAuthn() with an origin that has no host: want an error, got nil")
	}
}

// run must protect the process before it reads anything, so that holds even on a
// boot that goes no further than missing configuration. In a child process,
// because the protection cannot be undone.
func TestRun_HardensTheProcessFirst(t *testing.T) {
	const childEnv = "CHUVAR_APISERVER_TEST_HARDEN_CHILD"
	if os.Getenv(childEnv) == "1" {
		if err := run(newTripwire(os.Exit)); err == nil {
			t.Fatal("run() succeeded without DATABASE_URL")
		}
		assertNonDumpable(t)
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestRun_HardensTheProcessFirst$", "-test.v")
	cmd.Env = append(os.Environ(), childEnv+"=1", "DATABASE_URL=", "DATABASE_URL_FILE=")
	out, err := cmd.CombinedOutput()
	if err != nil || !bytes.Contains(out, []byte("--- PASS")) {
		t.Fatalf("child process: %v\n%s", err, out)
	}
	// Where the protection does not exist, the operator must be told.
	if warned := bytes.Contains(out, []byte("this platform has no protection")); warned != (runtime.GOOS != "linux") {
		t.Errorf("warned about missing protection = %v on %s\n%s", warned, runtime.GOOS, out)
	}
}

func clearCustodyEnv(t *testing.T) {
	t.Helper()
	for _, name := range []string{"BACKEND", "FILE", "KEY_FILE", "CREATE", "PASSPHRASE_FILE", "1PASSWORD_REFERENCE", "ALLOW_UNSEALED"} {
		t.Setenv("CHUVAR_CUSTODY_"+name, "")
	}
}

// openSealedStore must go through custody.MasterKeyBackend, or its refusals guard
// nothing. These cases stop before the database is touched.
func TestOpenSealedStore_UsesTheConfiguredBackend(t *testing.T) {
	clearCustodyEnv(t)
	if _, err := openSealedStore(context.Background(), nil, newTripwire(nil)); err == nil || !strings.Contains(err.Error(), "CHUVAR_CUSTODY_BACKEND is not set") {
		t.Errorf("unconfigured: error = %v, want a refusal naming CHUVAR_CUSTODY_BACKEND", err)
	}

	t.Setenv("CHUVAR_CUSTODY_BACKEND", "file")
	t.Setenv("CHUVAR_CUSTODY_ALLOW_UNSEALED", "1")
	t.Setenv("CHUVAR_CUSTODY_FILE", filepath.Join(t.TempDir(), "missing.key"))
	if _, err := openSealedStore(context.Background(), nil, newTripwire(nil)); !errors.Is(err, custody.ErrNoKeyFile) || !strings.Contains(err.Error(), "vault init") {
		t.Errorf("missing file: error = %v, want ErrNoKeyFile and what to run", err)
	}

	// A key created here would open nothing and be left lying where the real one
	// belongs.
	t.Setenv("CHUVAR_CUSTODY_CREATE", "1")
	if _, err := openSealedStore(context.Background(), nil, newTripwire(nil)); err == nil || !strings.Contains(err.Error(), "unset CHUVAR_CUSTODY_CREATE") {
		t.Errorf("create: error = %v, want a refusal", err)
	}
	if _, err := os.Stat(os.Getenv("CHUVAR_CUSTODY_FILE")); err == nil {
		t.Error("a key file was created")
	}
}

// The whole path at boot: refuse until the vault exists, open it with the
// enrolled key, and say something useful about any other key.
func TestOpenSealedStore_OpensOnlyWithAnEnrolledKey(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()
	pool, err := db.Open(ctx, os.Getenv("DATABASE_URL"))
	if err != nil {
		t.Fatalf("db.Open() error = %v", err)
	}
	defer pool.Close()
	if _, err := pool.Exec(ctx, `TRUNCATE data_keys`); err != nil { // as before the first vault init
		t.Fatalf("clearing data_keys: %v", err)
	}

	dir := t.TempDir()
	useKeyFile := func(name string) *custody.Key {
		t.Helper()
		path := filepath.Join(dir, name)
		raw, err := (&custody.FileBackend{Path: path, AllowCreate: true}).Unseal(ctx)
		if err != nil {
			t.Fatalf("Unseal(%s) error = %v", name, err)
		}
		key, err := custody.NewKey(raw)
		if err != nil {
			t.Fatalf("NewKey() error = %v", err)
		}
		t.Cleanup(key.Destroy)
		t.Setenv("CHUVAR_CUSTODY_FILE", path)
		return key
	}
	clearCustodyEnv(t)
	t.Setenv("CHUVAR_CUSTODY_BACKEND", "file")
	t.Setenv("CHUVAR_CUSTODY_ALLOW_UNSEALED", "1")
	enrolled := useKeyFile("enrolled.key")

	if _, err := openSealedStore(ctx, pool, newTripwire(nil)); !errors.Is(err, store.ErrVaultNotInitialised) || !strings.Contains(err.Error(), "vault init") {
		t.Fatalf("before init: error = %v, want ErrVaultNotInitialised and what to run", err)
	}
	if err := st.InitVault(ctx, enrolled, "file", nil); err != nil {
		t.Fatalf("InitVault() error = %v", err)
	}
	sealed, err := openSealedStore(ctx, pool, newTripwire(nil))
	if err != nil {
		t.Fatalf("after init: error = %v", err)
	}
	if _, err := sealed.CreateReviewerToken(ctx, "device", "plaintext-token", "JBSWY3DPEHPK3PXP", store.AuthenticatedReviewer{Label: "test"}); err != nil {
		t.Errorf("CreateReviewerToken() on the opened store: %v", err)
	}

	w, codes := stoppable()
	w.arm(func(context.Context, string, string) (string, error) { return "id", nil })
	tripped, err := openSealedStore(ctx, pool, w)
	if err != nil {
		t.Fatalf("opening it again: error = %v", err)
	}
	if len(w.cleanup) != 2 {
		t.Errorf("%d things to do when it stops, want 2: the custody key, and the data keys", len(w.cleanup))
	}
	w.trip("refused_query", "")
	exitCode(t, codes)
	if _, err := tripped.CreateReviewerToken(ctx, "device", "another-token", "JBSWY3DPEHPK3PXP", store.AuthenticatedReviewer{Label: "test"}); !errors.Is(err, custody.ErrKeyDestroyed) {
		t.Errorf("after a trip: error = %v, want ErrKeyDestroyed", err)
	}

	useKeyFile("other.key")
	if _, err := openSealedStore(ctx, pool, newTripwire(nil)); !errors.Is(err, store.ErrFactorNotEnrolled) || !strings.Contains(err.Error(), "vault status") {
		t.Errorf("other key: error = %v, want ErrFactorNotEnrolled and what to run", err)
	}
}

// Nothing may be served while a row has no sealed copy, or a wrong one.
func TestOpenSealedStore_SealsOlderRowsAndRefusesWrongCopies(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()
	pool, err := db.Open(ctx, os.Getenv("DATABASE_URL"))
	if err != nil {
		t.Fatalf("db.Open() error = %v", err)
	}
	t.Cleanup(pool.Close)
	if _, err := pool.Exec(ctx, `TRUNCATE data_keys`); err != nil { // as before the first vault init
		t.Fatalf("clearing data_keys: %v", err)
	}
	clearCustodyEnv(t)
	t.Setenv("CHUVAR_CUSTODY_BACKEND", "file")
	t.Setenv("CHUVAR_CUSTODY_ALLOW_UNSEALED", "1")
	path := filepath.Join(t.TempDir(), "master.key")
	t.Setenv("CHUVAR_CUSTODY_FILE", path)
	raw, err := (&custody.FileBackend{Path: path, AllowCreate: true}).Unseal(ctx)
	if err != nil {
		t.Fatalf("Unseal() error = %v", err)
	}
	key, err := custody.NewKey(raw)
	if err != nil {
		t.Fatalf("NewKey() error = %v", err)
	}
	defer key.Destroy()
	if err := st.InitVault(ctx, key, "file", nil); err != nil {
		t.Fatalf("InitVault() error = %v", err)
	}
	t.Cleanup(func() {
		if _, err := pool.Exec(ctx, `TRUNCATE staged_diffs CASCADE`); err != nil {
			t.Errorf("clearing staged_diffs: %v", err)
		}
	})
	if _, err := pool.Exec(ctx, `INSERT INTO staged_diffs (subject, content, proposed_scopes) VALUES ('a', 'from an older version', '{home}')`); err != nil {
		t.Fatalf("inserting: %v", err)
	}

	opened, err := openSealedStore(ctx, pool, newTripwire(nil))
	if err != nil {
		t.Fatalf("with an older row: error = %v", err)
	}
	var sealed bool
	if err := pool.QueryRow(ctx, `SELECT content_enc IS NOT NULL FROM staged_diffs`).Scan(&sealed); err != nil || !sealed {
		t.Fatalf("sealed = %v, error = %v; want the older row sealed", sealed, err)
	}

	// With a fact in the database, the next start loads it before anything is served.
	diff, _, err := opened.ProposeDiff(ctx, "a", "a fact to load", []string{"home"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("ProposeDiff() error = %v", err)
	}
	if _, err := opened.CommitDiff(ctx, diff.ID, "someone", nil, ""); err != nil {
		t.Fatalf("CommitDiff() error = %v", err)
	}
	var log bytes.Buffer
	before := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	_, err = openSealedStore(ctx, pool, newTripwire(nil))
	slog.SetDefault(before)
	if err != nil || !strings.Contains(log.String(), "opened=1 held=1") || strings.Contains(log.String(), "a fact to load") {
		t.Fatalf("with a fact: error = %v, want it loaded, and its content not logged:\n%s", err, log.String())
	}

	if _, err := pool.Exec(ctx, `UPDATE staged_diffs SET content = 'edited'`); err != nil {
		t.Fatalf("updating: %v", err)
	}
	if st, err := openSealedStore(ctx, pool, newTripwire(nil)); st != nil || !errors.Is(err, store.ErrSealedCopyWrong) {
		t.Fatalf("with a wrong copy: store = %v, error = %v; want ErrSealedCopyWrong", st, err)
	}
}

// An unacknowledged tripwire event, a record that cannot be used, or too many rights stop the start
// before the custody key is opened. Without any of them, the start gets as far as that.
func TestRun_StaysDownAfterATripwire(t *testing.T) {
	const childEnv = "CHUVAR_APISERVER_TEST_TRIPWIRE_CHILD"
	if os.Getenv(childEnv) == "1" {
		if err := run(newTripwire(os.Exit)); err != nil {
			t.Fatalf("run() error = %v", err)
		}
		return
	}
	testStore(t)
	ctx := context.Background()
	pool, err := db.Open(ctx, os.Getenv("DATABASE_URL"))
	if err != nil {
		t.Fatalf("db.Open() error = %v", err)
	}
	t.Cleanup(pool.Close)
	statement := func(sql string) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	start := func(want, not string) {
		t.Helper()
		cmd := exec.Command(os.Args[0], "-test.run=^TestRun_StaysDownAfterATripwire$")
		cmd.Env = append(os.Environ(), childEnv+"=1", "CHUVAR_CUSTODY_BACKEND=", "CHUVAR_CUSTODY_CREATE=")
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), want) || strings.Contains(string(out), not) {
			t.Fatalf("start: error = %v, want %q and not %q in:\n%s", err, want, not, out)
		}
	}
	const custodyAsked, tripped, unusable = "CHUVAR_CUSTODY_BACKEND is not set", "a tripwire stopped chuvar", "the record of tripwire events cannot be used"

	statement(`DELETE FROM tripwire_events`)
	t.Cleanup(func() { statement(`DELETE FROM tripwire_events`) })
	start(custodyAsked, tripped)
	statement(`INSERT INTO tripwire_events (signal) VALUES ('foreign_connection')`)
	start(tripped, custodyAsked)
	statement(`UPDATE tripwire_events SET acknowledged_at = now()`)
	start(custodyAsked, tripped)

	statement(`GRANT DELETE ON audit_log TO chuvar_app`)
	t.Cleanup(func() { statement(`REVOKE DELETE ON audit_log FROM chuvar_app`) })
	start("chuvar_app: DELETE on table public.audit_log", custodyAsked)
	statement(`REVOKE DELETE ON audit_log FROM chuvar_app`)

	statement(`ALTER TABLE tripwire_events RENAME TO tripwire_events_away; REVOKE ALL ON tripwire_events_away FROM chuvar_app`)
	defer statement(`ALTER TABLE tripwire_events_away RENAME TO tripwire_events; GRANT SELECT, INSERT (signal, detail) ON tripwire_events TO chuvar_app`)
	start(unusable, custodyAsked)
}
