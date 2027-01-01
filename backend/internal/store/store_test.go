package store

import (
	"context"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pgvector/pgvector-go"
	"github.com/stretchr/testify/require"

	"github.com/abradner/chuvar/backend/internal/custody"
	"github.com/abradner/chuvar/backend/internal/db"
	"github.com/abradner/chuvar/backend/internal/store/sqlcgen"
)

// These are integration tests against a real Postgres+pgvector instance (the raw
// SQL — especially the scope-filtering CTEs in facts.go — is exactly the kind of
// thing that looks right and silently isn't; a mock wouldn't catch that). They run
// against docker-compose's local instance and are skipped if DATABASE_URL isn't
// set, per AGENTS.md's testing note preferring integration-level coverage.
//
// The Store holds working data keys. The database only knows their ids: tests that
// open or change the vault itself start from emptyVault.
func testStore(t *testing.T) (*Store, *pgxpool.Pool) {
	t.Helper()
	s, pool := emptyVault(t)
	registerKeys(t, pool, s.keys)
	return s, pool
}

// registerKeys makes keys the database's current ones.
func registerKeys(t *testing.T, pool *pgxpool.Pool, keys Keys) {
	t.Helper()
	_, err := pool.Exec(context.Background(), `INSERT INTO data_keys (purpose, id, wrapped_key) VALUES ($1, $2, '\x00'), ($3, $4, '\x00')
		ON CONFLICT (purpose) DO UPDATE SET id = excluded.id`, DataKeyPurposeSecrets, keys.Secrets.ID, DataKeyPurposeVault, keys.Vault.ID)
	require.NoError(t, err)
}

// emptyVault is testStore for a database in which `vault init` has not run yet.
func emptyVault(t *testing.T) (*Store, *pgxpool.Pool) {
	t.Helper()
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		t.Skip("DATABASE_URL not set; skipping store integration tests (see docker-compose.yml)")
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

	// Isolate each test: truncate everything before it runs rather than after, so a
	// failed run leaves data behind to inspect.
	// capability_grant_identities/capability_grant_tokens (added by
	// 20260809140000_capability_grant_signing) FK-reference grants with ON
	// DELETE CASCADE — that only governs DELETE, not TRUNCATE, so a bare
	// TRUNCATE of grants now fails with "cannot truncate a table
	// referenced in a foreign key constraint" unless the referencing
	// tables are named here too. This package never writes either table
	// (internal/broker does, on its own), so they're always empty when
	// this runs; listed for the TRUNCATE, not because any test here
	// exercises them.
	_, err = pool.Exec(ctx, `TRUNCATE facts, fact_scopes, grants, grant_scopes, staged_diffs, audit_log, reviewer_tokens, agent_tokens, grant_requests, data_keys, propose_write_rate_limits, capability_grant_identities, capability_grant_tokens, signing_policies, webauthn_credentials, webauthn_challenges, enrollment_latch, kek_wrappings`)
	if err != nil {
		t.Fatalf("truncating tables: %v", err)
	}
	// Afterwards too: the kek_wrappings down migration refuses to run while the
	// table has rows, and internal/db's tests step it back.
	t.Cleanup(func() {
		if _, err := pool.Exec(ctx, `TRUNCATE kek_wrappings`); err != nil {
			t.Errorf("clearing kek_wrappings: %v", err)
		}
	})

	// Sealed by default: enrolling a TOTP secret needs a key, and a test Store
	// that couldn't do it would just be a different Store from the real one.
	// The unsealed case has its own coverage in vault_keys_test.go.
	//
	// The Store connects with the rights apiserver really has; the returned pool is
	// the owner's, for setting up and inspecting.
	return NewSealed(serviceRolePool(t), testKeys(t)), pool
}

// serviceRolePool connects with the rights apiserver and vault really have.
func serviceRolePool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	u, err := db.ParseAddress(os.Getenv("DATABASE_URL"))
	require.NoError(t, err)
	q := u.Query()
	q.Set("role", "chuvar_app")
	u.RawQuery = q.Encode()
	pool, err := db.Open(context.Background(), u.String())
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	var role string
	require.NoError(t, pool.QueryRow(context.Background(), `SELECT current_user`).Scan(&role))
	require.Equal(t, "chuvar_app", role)
	return pool
}

// testKeys mints data keys scoped to a single test.
func testKeys(t *testing.T) Keys {
	return Keys{Secrets: testDataKey(t), Vault: testDataKey(t)}
}

func testDataKey(t *testing.T) DataKey {
	return DataKey{ID: uuid.NewString(), Key: testSecretKey(t)}
}

// testSecretKey mints a data-encryption key scoped to a single test.
func testSecretKey(t *testing.T) *custody.Key {
	t.Helper()
	raw, err := custody.GenerateKey()
	if err != nil {
		t.Fatalf("custody.GenerateKey() error = %v", err)
	}
	key, err := custody.NewKey(raw)
	if err != nil {
		t.Fatalf("custody.NewKey() error = %v", err)
	}
	t.Cleanup(key.Destroy)
	return key
}

func TestGrants_CreateListRevoke(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	g, err := s.CreateGrant(ctx, "agent-a", []string{"projects.spritz.read", "identity.basic"}, "memory", "facts", nil, "human-reviewer")
	if err != nil {
		t.Fatalf("CreateGrant() error = %v", err)
	}
	if g.ID == "" {
		t.Fatal("CreateGrant() returned empty ID")
	}

	grants, err := s.ListGrants(ctx, "agent-a")
	if err != nil {
		t.Fatalf("ListGrants() error = %v", err)
	}
	if len(grants) != 1 || len(grants[0].Scopes) != 2 {
		t.Fatalf("ListGrants() = %+v, want 1 grant with 2 scopes", grants)
	}

	granted, err := s.GrantedScopes(ctx, "agent-a")
	if err != nil {
		t.Fatalf("GrantedScopes() error = %v", err)
	}
	if len(granted) != 2 {
		t.Fatalf("GrantedScopes() = %v, want 2 scopes", granted)
	}

	if err := s.RevokeGrant(ctx, g.ID, "human-reviewer"); err != nil {
		t.Fatalf("RevokeGrant() error = %v", err)
	}
	granted, err = s.GrantedScopes(ctx, "agent-a")
	if err != nil {
		t.Fatalf("GrantedScopes() after revoke error = %v", err)
	}
	if len(granted) != 0 {
		t.Fatalf("GrantedScopes() after revoke = %v, want none", granted)
	}

	// Revoking again should error, not silently succeed.
	if err := s.RevokeGrant(ctx, g.ID, "human-reviewer"); err == nil {
		t.Fatal("RevokeGrant() on already-revoked grant: want error, got nil")
	}
}

// TestListGrants_ScopesPerGrant guards the array_agg subquery that replaced
// ListGrants' per-grant ListGrantScopes N+1 call (mirroring
// ListGrantsNearingExpiry's identical fix): with several grants for the same
// subject carrying different scope counts, a join gone wrong (e.g. a plain
// JOIN instead of a scalar subquery cross-multiplying rows, or scopes
// attached to the wrong grant) would either change the returned grant count,
// duplicate/drop scopes, or mix scopes across grants — none of which the
// single-grant assertion in TestGrants_CreateListRevoke would catch.
func TestListGrants_ScopesPerGrant(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	single, err := s.CreateGrant(ctx, "agent-a", []string{"identity.basic"}, "memory", "facts", nil, "human-reviewer")
	if err != nil {
		t.Fatalf("CreateGrant() (single-scope) error = %v", err)
	}
	triple, err := s.CreateGrant(ctx, "agent-a",
		[]string{"projects.spritz.read", "projects.spritz.write", "identity.basic"},
		"memory", "facts", nil, "human-reviewer")
	if err != nil {
		t.Fatalf("CreateGrant() (triple-scope) error = %v", err)
	}

	grants, err := s.ListGrants(ctx, "agent-a")
	if err != nil {
		t.Fatalf("ListGrants() error = %v", err)
	}
	if len(grants) != 2 {
		t.Fatalf("ListGrants() = %+v, want 2 grants", grants)
	}

	byID := make(map[string][]string, len(grants))
	for _, g := range grants {
		byID[g.ID] = g.Scopes
	}

	wantSingle := []string{"identity.basic"}
	if got := byID[single.ID]; !scopeSetsEqual(got, wantSingle) {
		t.Fatalf("ListGrants() scopes for single-scope grant %s = %v, want %v", single.ID, got, wantSingle)
	}
	wantTriple := []string{"projects.spritz.read", "projects.spritz.write", "identity.basic"}
	if got := byID[triple.ID]; !scopeSetsEqual(got, wantTriple) {
		t.Fatalf("ListGrants() scopes for triple-scope grant %s = %v, want %v", triple.ID, got, wantTriple)
	}
}

// scopeSetsEqual compares two scope slices as sets, since array_agg over
// grant_scopes (a table with no secondary ordering column) makes no promise
// about element order — only about which scopes belong to which grant.
func scopeSetsEqual(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	counts := make(map[string]int, len(want))
	for _, s := range want {
		counts[s]++
	}
	for _, s := range got {
		counts[s]--
	}
	for _, c := range counts {
		if c != 0 {
			return false
		}
	}
	return true
}

func TestRenewGrant_ExtendsExpiry(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	shortTTL := time.Minute
	g, err := s.CreateGrant(ctx, "agent-a", []string{"identity.basic"}, "memory", "facts", &shortTTL, "human-reviewer")
	if err != nil {
		t.Fatalf("CreateGrant() error = %v", err)
	}

	renewed, err := s.RenewGrant(ctx, g.ID, time.Hour, "human-reviewer")
	if err != nil {
		t.Fatalf("RenewGrant() error = %v", err)
	}
	if renewed.ExpiresAt == nil || !renewed.ExpiresAt.After(*g.ExpiresAt) {
		t.Fatalf("RenewGrant() ExpiresAt = %v, want later than the original %v", renewed.ExpiresAt, g.ExpiresAt)
	}
	if !renewed.Active(time.Now()) {
		t.Error("renewed grant should be Active")
	}
}

func TestRenewGrant_RevokedGrantRejected(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	g, err := s.CreateGrant(ctx, "agent-a", []string{"identity.basic"}, "memory", "facts", nil, "human-reviewer")
	if err != nil {
		t.Fatalf("CreateGrant() error = %v", err)
	}
	if err := s.RevokeGrant(ctx, g.ID, "human-reviewer"); err != nil {
		t.Fatalf("RevokeGrant() error = %v", err)
	}

	if _, err := s.RenewGrant(ctx, g.ID, time.Hour, "human-reviewer"); err == nil {
		t.Fatal("RenewGrant() on a revoked grant: want error, got nil")
	}
}

// A capability grant must not be renewable through the memory-grant path. No
// surface can create one yet (both API and MCP hardcode kind='memory'), so this
// inserts one directly — the only way to exercise a latch closed ahead of the
// door it guards. When the capability broker gains a real creation path, this test keeps
// renewal from silently inheriting memory semantics on the way through.
func TestRenewGrant_CapabilityGrantRejected(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()

	// depth must be NULL for kind='capability' — the grants_kind_depth_pairing
	// CHECK enforces the pairing, so this insert also asserts that constraint
	// still says what it did when it was written.
	var id string
	err := pool.QueryRow(ctx,
		`INSERT INTO grants (subject, kind, depth, expires_at)
		 VALUES ($1, 'capability', NULL, now() + interval '1 hour') RETURNING id`,
		"agent-capability",
	).Scan(&id)
	if err != nil {
		t.Fatalf("seeding a capability grant: %v", err)
	}

	if _, err := s.RenewGrant(ctx, id, time.Hour, "human-reviewer"); err == nil {
		t.Fatal("RenewGrant() renewed a capability grant: want error, got nil")
	}

	// And the memory path is unaffected — the filter must not be so broad it
	// breaks the case renewal was actually built for.
	g, err := s.CreateGrant(ctx, "agent-a", []string{"identity.basic"}, "memory", "facts", nil, "human-reviewer")
	if err != nil {
		t.Fatalf("CreateGrant() error = %v", err)
	}
	if _, err := s.RenewGrant(ctx, g.ID, time.Hour, "human-reviewer"); err != nil {
		t.Fatalf("RenewGrant() on a memory grant error = %v", err)
	}
}

func TestRenewGrant_AlreadyExpiredGrantRejected(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	past := -time.Hour
	g, err := s.CreateGrant(ctx, "agent-a", []string{"identity.basic"}, "memory", "facts", &past, "human-reviewer")
	if err != nil {
		t.Fatalf("CreateGrant() error = %v", err)
	}

	// A lapsed grant needs a fresh CreateGrant decision, not a renewal — see
	// RenewGrant's doc comment.
	if _, err := s.RenewGrant(ctx, g.ID, time.Hour, "human-reviewer"); err == nil {
		t.Fatal("RenewGrant() on an already-expired grant: want error, got nil")
	}
}

func TestRenewGrant_NonPositiveTTLRejected(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	g, err := s.CreateGrant(ctx, "agent-a", []string{"identity.basic"}, "memory", "facts", nil, "human-reviewer")
	if err != nil {
		t.Fatalf("CreateGrant() error = %v", err)
	}

	if _, err := s.RenewGrant(ctx, g.ID, 0, "human-reviewer"); err == nil {
		t.Fatal("RenewGrant() with ttl=0: want error, got nil (renewing into \"no expiry\" isn't allowed)")
	}
}

func TestRenewGrant_LogsAuditEventAtomically(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()

	g, err := s.CreateGrant(ctx, "agent-a", []string{"identity.basic"}, "memory", "facts", nil, "human-reviewer")
	if err != nil {
		t.Fatalf("CreateGrant() error = %v", err)
	}
	if _, err := s.RenewGrant(ctx, g.ID, time.Hour, "human-reviewer"); err != nil {
		t.Fatalf("RenewGrant() error = %v", err)
	}

	var count int
	if err := pool.QueryRow(ctx,
		`SELECT count(*) FROM audit_log WHERE event_type = 'grant_renewed' AND grant_id = $1 AND subject = 'human-reviewer'`,
		g.ID,
	).Scan(&count); err != nil {
		t.Fatalf("querying audit_log: %v", err)
	}
	if count != 1 {
		t.Fatalf("audit_log rows for grant_renewed = %d, want 1", count)
	}
}

func TestListGrantsNearingExpiry(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	soonTTL := 30 * time.Minute
	soon, err := s.CreateGrant(ctx, "agent-a", []string{"identity.basic"}, "memory", "facts", &soonTTL, "human-reviewer")
	if err != nil {
		t.Fatalf("CreateGrant() (soon) error = %v", err)
	}
	laterTTL := 7 * 24 * time.Hour
	if _, err := s.CreateGrant(ctx, "agent-b", []string{"identity.basic"}, "memory", "facts", &laterTTL, "human-reviewer"); err != nil {
		t.Fatalf("CreateGrant() (later) error = %v", err)
	}
	if _, err := s.CreateGrant(ctx, "agent-c", []string{"identity.basic"}, "memory", "facts", nil, "human-reviewer"); err != nil {
		t.Fatalf("CreateGrant() (no expiry) error = %v", err)
	}
	revokedTTL := 30 * time.Minute
	revoked, err := s.CreateGrant(ctx, "agent-d", []string{"identity.basic"}, "memory", "facts", &revokedTTL, "human-reviewer")
	if err != nil {
		t.Fatalf("CreateGrant() (revoked) error = %v", err)
	}
	if err := s.RevokeGrant(ctx, revoked.ID, "human-reviewer"); err != nil {
		t.Fatalf("RevokeGrant() error = %v", err)
	}

	expiring, err := s.ListGrantsNearingExpiry(ctx, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatalf("ListGrantsNearingExpiry() error = %v", err)
	}
	if len(expiring) != 1 || expiring[0].ID != soon.ID {
		t.Fatalf("ListGrantsNearingExpiry() = %+v, want exactly the soon-to-expire grant %s (not the far-out, no-expiry, or revoked ones)", expiring, soon.ID)
	}
	// Scopes come from the query's array_agg subquery, not a separate
	// ListGrantScopes call — assert they actually round-trip, not just that
	// the field exists.
	if len(expiring[0].Scopes) != 1 || expiring[0].Scopes[0] != "identity.basic" {
		t.Fatalf("ListGrantsNearingExpiry() Scopes = %v, want [identity.basic]", expiring[0].Scopes)
	}
}

func TestGrantedScopeDepths_RoundTripsDepthPerScope(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	if _, err := s.CreateGrant(ctx, "agent-a", []string{"identity.basic"}, "memory", "summary", nil, "human-reviewer"); err != nil {
		t.Fatalf("CreateGrant() error = %v", err)
	}
	if _, err := s.CreateGrant(ctx, "agent-a", []string{"projects.spritz.read"}, "memory", "full", nil, "human-reviewer"); err != nil {
		t.Fatalf("CreateGrant() error = %v", err)
	}

	depths, err := s.GrantedScopeDepths(ctx, "agent-a")
	if err != nil {
		t.Fatalf("GrantedScopeDepths() error = %v", err)
	}
	got := map[string]string{}
	for _, g := range depths {
		got[g.Scope] = g.Depth
	}
	want := map[string]string{"identity.basic": "summary", "projects.spritz.read": "full"}
	if len(got) != len(want) || got["identity.basic"] != want["identity.basic"] || got["projects.spritz.read"] != want["projects.spritz.read"] {
		t.Fatalf("GrantedScopeDepths() = %v, want %v", got, want)
	}
}

func TestGrants_ExpiredExcludedFromGrantedScopes(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	past := -time.Hour
	if _, err := s.CreateGrant(ctx, "agent-b", []string{"identity.basic"}, "memory", "facts", &past, "human-reviewer"); err != nil {
		t.Fatalf("CreateGrant() error = %v", err)
	}

	granted, err := s.GrantedScopes(ctx, "agent-b")
	if err != nil {
		t.Fatalf("GrantedScopes() error = %v", err)
	}
	if len(granted) != 0 {
		t.Fatalf("GrantedScopes() with expired grant = %v, want none", granted)
	}
}

func TestCreateGrant_InvalidDepthRejected(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	if _, err := s.CreateGrant(ctx, "agent-a", []string{"identity.basic"}, "memory", "bogus", nil, "human-reviewer"); err == nil {
		t.Fatal("CreateGrant() with invalid depth: want error, got nil")
	}
}

func TestCreateGrant_EmptyKindDefaultsToMemory(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	g, err := s.CreateGrant(ctx, "agent-a", []string{"identity.basic"}, "", "facts", nil, "human-reviewer")
	if err != nil {
		t.Fatalf("CreateGrant() with empty kind error = %v", err)
	}
	if g.Kind != GrantKindMemory {
		t.Errorf("Kind = %q, want %q (empty kind should default to memory)", g.Kind, GrantKindMemory)
	}
}

func TestCreateGrant_InvalidKindRejected(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	if _, err := s.CreateGrant(ctx, "agent-a", []string{"identity.basic"}, "bogus-kind", "facts", nil, "human-reviewer"); err == nil {
		t.Fatal("CreateGrant() with invalid kind: want error, got nil")
	}
}

func TestCreateGrant_CapabilityKindRequiresNoDepth(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	if _, err := s.CreateGrant(ctx, "agent-a", []string{"identity.basic"}, "capability", "facts", nil, "human-reviewer"); err == nil {
		t.Fatal("CreateGrant() with kind=capability and a depth set: want error, got nil (there's no equivalent concept for a capability grant)")
	}
}

func TestCreateGrant_CapabilityKindWithNoDepthSucceeds(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	g, err := s.CreateGrant(ctx, "agent-a", []string{"git.sign:github.com/abradner/chuvar"}, "capability", "", nil, "human-reviewer")
	if err != nil {
		t.Fatalf("CreateGrant() with kind=capability, no depth: error = %v", err)
	}
	if g.Kind != GrantKindCapability {
		t.Errorf("Kind = %q, want %q", g.Kind, GrantKindCapability)
	}
	if g.Depth != "" {
		t.Errorf("Depth = %q, want empty for a capability grant", g.Depth)
	}

	// Round-trips through ListGrants the same way.
	grants, err := s.ListGrants(ctx, "agent-a")
	if err != nil {
		t.Fatalf("ListGrants() error = %v", err)
	}
	if len(grants) != 1 || grants[0].Kind != GrantKindCapability || grants[0].Depth != "" {
		t.Fatalf("ListGrants() = %+v, want one capability grant with empty depth", grants)
	}
}

// TestCreateGrant_CapabilityKindRequiresTargetedScope is the require-target
// rule decided 2026-08-09 (docs/capability-broker.md): a capability-kind
// grant with an untargeted scope must be refused at creation, not silently
// accepted as a grant that (per Covers' fail-closed target semantics) could
// never authorize a targeted request anyway.
func TestCreateGrant_CapabilityKindRequiresTargetedScope(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	if _, err := s.CreateGrant(ctx, "agent-a", []string{"git.sign"}, "capability", "", nil, "human-reviewer"); err == nil {
		t.Fatal("CreateGrant() with kind=capability and an untargeted scope: want error, got nil (fail-closed: an untargeted capability scope is rejected at creation)")
	}

	// No partial grant left behind by the rejected call.
	grants, err := s.ListGrants(ctx, "agent-a")
	if err != nil {
		t.Fatalf("ListGrants() error = %v", err)
	}
	if len(grants) != 0 {
		t.Fatalf("ListGrants() after a rejected CreateGrant() = %+v, want none", grants)
	}
}

// TestCreateGrant_MemoryKindUntargetedScopeStillSucceeds pins the "memory
// scopes are unaffected" half of the same decision: an ordinary memory-kind
// scope (which never carries a target) must keep working exactly as before,
// even though it's syntactically "untargeted" in the same sense a rejected
// capability scope is.
func TestCreateGrant_MemoryKindUntargetedScopeStillSucceeds(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	g, err := s.CreateGrant(ctx, "agent-a", []string{"identity.basic"}, "memory", "facts", nil, "human-reviewer")
	if err != nil {
		t.Fatalf("CreateGrant() with kind=memory and an untargeted (ordinary) scope: error = %v, want nil", err)
	}
	if g.Kind != GrantKindMemory {
		t.Errorf("Kind = %q, want %q", g.Kind, GrantKindMemory)
	}
}

// TestCreateGrant_MemoryKindRejectsTargetedScope is the dual of the
// capability require-target rule, found in review of #99: a memory-kind grant
// must refuse a *targeted* scope, because the memory read authorizer's LIKE
// queries (GrantedScopes -> scopePrefixes) match scopes target-blind, so a
// grant for "git.sign:repo" would authorize reads of a fact scoped
// "git.sign:repo.child" as if the target were more dotted segments — the
// cross-target read Covers forbids, leaking back in through SQL.
func TestCreateGrant_MemoryKindRejectsTargetedScope(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	if _, err := s.CreateGrant(ctx, "agent-a", []string{"git.sign:github.com/abradner/chuvar"}, "memory", "facts", nil, "human-reviewer"); err == nil {
		t.Fatal("CreateGrant() with kind=memory and a targeted scope: want error, got nil (a targeted scope reaching the target-blind fact-visibility SQL is a cross-target read)")
	}

	grants, err := s.ListGrants(ctx, "agent-a")
	if err != nil {
		t.Fatalf("ListGrants() error = %v", err)
	}
	if len(grants) != 0 {
		t.Fatalf("ListGrants() after a rejected CreateGrant() = %+v, want none", grants)
	}
}

// TestProposeDiff_RejectsTargetedFactScope closes the concrete exploit Codex
// described on #99: a fact created with a targeted scope ("git.sign:repo.child")
// is later readable through a memory grant for the ancestor ("git.sign:repo")
// because scopePrefixes turns that grant into a "git.sign:repo.%" LIKE pattern
// that matches the child target-blind. Rejecting the targeted scope at the fact
// write path keeps the SQL from ever seeing a target.
func TestProposeDiff_RejectsTargetedFactScope(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	_, _, err := s.ProposeDiff(ctx, "agent-a", "some fact content", []string{"git.sign:github.com/abradner/chuvar"}, unitVector(0), nil, nil)
	if err == nil {
		t.Fatal("ProposeDiff() with a targeted fact scope: want error, got nil (a targeted fact scope is matched target-blind by the visibility SQL)")
	}

	// An ordinary untargeted fact scope must still propose cleanly.
	if _, _, err := s.ProposeDiff(ctx, "agent-a", "some fact content", []string{"preferences.coffee"}, unitVector(1), nil, nil); err != nil {
		t.Fatalf("ProposeDiff() with an ordinary untargeted scope: error = %v, want nil", err)
	}
}

func TestStagedDiffs_ProposeCommitAndSupersede(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	vecA := unitVector(0)
	d, _, err := s.ProposeDiff(ctx, "agent-a", "user's favorite coffee is a flat white", []string{"preferences.coffee"}, vecA, nil, fullDepth([]string{"preferences.coffee"}))
	if err != nil {
		t.Fatalf("ProposeDiff() error = %v", err)
	}
	if d.Status != DiffPending {
		t.Fatalf("ProposeDiff() status = %v, want pending", d.Status)
	}
	if d.DedupeVerdict == nil || *d.DedupeVerdict != DedupeNovel {
		t.Fatalf("ProposeDiff() first proposal verdict = %v, want novel", d.DedupeVerdict)
	}

	fact, err := s.CommitDiff(ctx, d.ID, "human-reviewer", vecA, "")
	if err != nil {
		t.Fatalf("CommitDiff() error = %v", err)
	}
	if len(fact.Scopes) != 1 || fact.Scopes[0] != "preferences.coffee" {
		t.Fatalf("CommitDiff() fact.Scopes = %v, want [preferences.coffee]", fact.Scopes)
	}

	// Committing an already-committed diff should error.
	if _, err := s.CommitDiff(ctx, d.ID, "human-reviewer", vecA, ""); err == nil {
		t.Fatal("CommitDiff() on already-committed diff: want error, got nil")
	}

	// Propose an update that supersedes the fact.
	d2, _, err := s.ProposeDiff(ctx, "agent-a", "user's favorite coffee is a long black", []string{"preferences.coffee"}, unitVector(1), &fact.ID, fullDepth([]string{"preferences.coffee"}))
	if err != nil {
		t.Fatalf("ProposeDiff() (supersede) error = %v", err)
	}
	newFact, err := s.CommitDiff(ctx, d2.ID, "human-reviewer", unitVector(1), "")
	if err != nil {
		t.Fatalf("CommitDiff() (supersede) error = %v", err)
	}

	granted := []string{"preferences.coffee"}
	results, err := s.SearchFacts(ctx, "coffee", unitVector(1), fullDepth(granted), 10)
	if err != nil {
		t.Fatalf("SearchFacts() error = %v", err)
	}
	for _, r := range results {
		if r.ID == fact.ID {
			t.Errorf("SearchFacts() returned superseded fact %s", fact.ID)
		}
	}
	found := false
	for _, r := range results {
		if r.ID == newFact.ID {
			found = true
		}
	}
	if !found {
		t.Errorf("SearchFacts() did not return the superseding fact %s among %+v", newFact.ID, results)
	}
}

func TestCommitDiff_ConcurrentSupersessionIsSerialized(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()

	vec := unitVector(7)
	original, _, err := s.ProposeDiff(ctx, "agent-a", "user's preferred name is Alex", []string{"identity.basic"}, vec, nil, fullDepth([]string{"identity.basic"}))
	if err != nil {
		t.Fatalf("ProposeDiff() error = %v", err)
	}
	targetFact, err := s.CommitDiff(ctx, original.ID, "human-reviewer", vec, "")
	if err != nil {
		t.Fatalf("CommitDiff() error = %v", err)
	}

	// Two diffs race to supersede the same fact.
	diffA, _, err := s.ProposeDiff(ctx, "agent-a", "user's preferred name is Alexander", []string{"identity.basic"}, unitVector(8), &targetFact.ID, fullDepth([]string{"identity.basic"}))
	if err != nil {
		t.Fatalf("ProposeDiff() (A) error = %v", err)
	}
	diffB, _, err := s.ProposeDiff(ctx, "agent-a", "user's preferred name is Al", []string{"identity.basic"}, unitVector(9), &targetFact.ID, fullDepth([]string{"identity.basic"}))
	if err != nil {
		t.Fatalf("ProposeDiff() (B) error = %v", err)
	}

	var wg sync.WaitGroup
	results := make([]error, 2)
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, results[0] = s.CommitDiff(ctx, diffA.ID, "reviewer-a", unitVector(8), "")
	}()
	go func() {
		defer wg.Done()
		_, results[1] = s.CommitDiff(ctx, diffB.ID, "reviewer-b", unitVector(9), "")
	}()
	wg.Wait()

	successes := 0
	for _, err := range results {
		if err == nil {
			successes++
		}
	}
	// This must hold regardless of goroutine scheduling: the lock on the target
	// fact row serializes the two transactions, so exactly one supersedes it and
	// the other gets a clear "already superseded" error — never both silently
	// succeeding (which would lose one supersession link with no error raised).
	if successes != 1 {
		t.Fatalf("concurrent CommitDiff racing to supersede the same fact: got %d successes, want exactly 1 (results: %v)", successes, results)
	}

	var supersededBy *string
	if err := pool.QueryRow(ctx, `SELECT superseded_by FROM facts WHERE id = $1`, targetFact.ID).Scan(&supersededBy); err != nil {
		t.Fatalf("querying superseded_by: %v", err)
	}
	if supersededBy == nil {
		t.Fatal("target fact was not marked superseded by either concurrent commit")
	}
}

// Somebody can propose a change to a fact while it is being replaced. If the proposal had to wait, it could hold another fact that the
// approval needs next, and neither would get on.
func TestProposeDiff_DoesNotWaitForAnApproval(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	first, _, err := s.ProposeDiff(ctx, "agent-a", "takes the early train", []string{"work"}, nil, nil, fullDepth([]string{"work"}))
	require.NoError(t, err)
	fact, err := s.CommitDiff(ctx, first.ID, "someone", nil, "")
	require.NoError(t, err)

	tx, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer tx.Rollback(ctx) //nolint:errcheck // only there to hold the lock
	qtx := s.q.WithTx(tx)
	_, err = qtx.LockTargetFact(ctx, fact.ID)
	require.NoError(t, err)

	propose := func(content string) error {
		short, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		_, _, err := s.ProposeDiff(short, "agent-a", content, []string{"work"}, nil, &fact.ID, fullDepth([]string{"work"}))
		return err
	}
	require.NoError(t, propose("takes the late train"), "while the fact is locked")
	now := pgtype.Timestamptz{Time: time.Now(), Valid: true}
	require.NoError(t, qtx.SupersedeFact(ctx, sqlcgen.SupersedeFactParams{InvalidAt: now, SupersededBy: &fact.ID, TargetID: fact.ID}))
	require.NoError(t, propose("takes the bus"), "while the fact is marked as replaced")
}

func TestSearchFacts_ScopeWithUnderscoreDoesNotWildcardMatch(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	vec := unitVector(10)
	// Postgres LIKE treats an unescaped `_` as "match any one character." Without
	// escaping the granted scope before building the LIKE pattern, a grant on
	// "projects_alpha" would produce the pattern "projects_alpha.%", which would
	// ALSO match a fact scoped to "projects1alpha.secret" — the digit standing in
	// for the `_`'s single-char wildcard — an unrelated, never-granted scope
	// leaking through. (The near-miss scope must itself be a valid scope now that
	// ProposeDiff validates fact scopes; a digit in place of the underscore keeps
	// the adversarial intent while staying lowercase-alphanumeric.)
	d, _, err := s.ProposeDiff(ctx, "agent-a", "a fact scoped to an unrelated underscore-adjacent scope",
		[]string{"projects1alpha.secret"}, vec, nil, fullDepth([]string{"projects1alpha.secret"}))
	if err != nil {
		t.Fatalf("ProposeDiff() error = %v", err)
	}
	if _, err := s.CommitDiff(ctx, d.ID, "human-reviewer", vec, ""); err != nil {
		t.Fatalf("CommitDiff() error = %v", err)
	}

	results, err := s.SearchFacts(ctx, "fact", vec, fullDepth([]string{"projects_alpha"}), 10)
	if err != nil {
		t.Fatalf("SearchFacts() error = %v", err)
	}
	if len(results) != 0 {
		t.Fatalf(`SearchFacts() granted "projects_alpha" leaked a fact scoped to "projects1alpha.secret": %+v`, results)
	}
}

func TestSearchFacts_FactWithNoScopesExcluded(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()

	// Inserted directly, bypassing CommitDiff's normal fact_scopes insert, specifically
	// to exercise the candidate_facts CTE's EXISTS(fact_scopes) clause against a fact
	// that has zero scope rows — every fact reaching this point through CommitDiff has
	// at least one, but the query shouldn't rely on that being the only way a row can
	// exist. Still goes through a real staged_diffs row for source_staged_diff_id: that
	// FK is NOT NULL (facts always trace back to the diff that produced them — AGENTS.md
	// §3.1), and this fixture shouldn't need to violate that invariant just to test an
	// unrelated code path.
	var diffID string
	err := pool.QueryRow(ctx,
		`INSERT INTO staged_diffs (subject, content, proposed_scopes, status) VALUES ($1, $2, $3, 'committed') RETURNING id`,
		"agent-a", "a fact with no scope tags at all", []string{"identity.basic"},
	).Scan(&diffID)
	if err != nil {
		t.Fatalf("inserting staged diff fixture: %v", err)
	}

	var factID string
	err = pool.QueryRow(ctx,
		`INSERT INTO facts (content, embedding, source_staged_diff_id) VALUES ($1, $2, $3) RETURNING id`,
		"a fact with no scope tags at all", pgvector.NewVector(unitVector(11)), diffID,
	).Scan(&factID)
	if err != nil {
		t.Fatalf("inserting scopeless fact: %v", err)
	}

	results, err := s.SearchFacts(ctx, "fact", unitVector(11), fullDepth([]string{"identity", "projects", "finances"}), 10)
	if err != nil {
		t.Fatalf("SearchFacts() error = %v", err)
	}
	for _, r := range results {
		if r.ID == factID {
			t.Fatalf("SearchFacts() returned a fact with zero fact_scopes rows: %+v", r)
		}
	}
}

func TestGrantedScopesToSearchFacts_MultiGrantPipelineWithRevocation(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	// Exercises the real GrantedScopes -> SearchFacts pipeline end to end, rather
	// than hand-building the granted-scope slice like the other intersection test
	// does — this is closer to what mcptools.read_with_scope_check actually does.
	vec := unitVector(12)
	d, _, err := s.ProposeDiff(ctx, "agent-a", "a fact needing two different grants worth of scope",
		[]string{"identity.basic", "projects.spritz.read"}, vec, nil, fullDepth([]string{"identity.basic", "projects.spritz.read"}))
	if err != nil {
		t.Fatalf("ProposeDiff() error = %v", err)
	}
	if _, err := s.CommitDiff(ctx, d.ID, "human-reviewer", vec, ""); err != nil {
		t.Fatalf("CommitDiff() error = %v", err)
	}

	g1, err := s.CreateGrant(ctx, "agent-a", []string{"identity.basic"}, "memory", "facts", nil, "human-reviewer")
	if err != nil {
		t.Fatalf("CreateGrant() error = %v", err)
	}
	if _, err := s.CreateGrant(ctx, "agent-a", []string{"projects.spritz.read"}, "memory", "facts", nil, "human-reviewer"); err != nil {
		t.Fatalf("CreateGrant() error = %v", err)
	}

	granted, err := s.GrantedScopes(ctx, "agent-a")
	if err != nil {
		t.Fatalf("GrantedScopes() error = %v", err)
	}
	results, err := s.SearchFacts(ctx, "fact", vec, fullDepth(granted), 10)
	if err != nil {
		t.Fatalf("SearchFacts() error = %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("SearchFacts() via real 2-grant pipeline = %+v, want 1 result", results)
	}

	// Revoke one of the two grants that together satisfy the fact's required
	// scopes — even though the other grant is still active, the fact needs both,
	// so it must disappear from results.
	if err := s.RevokeGrant(ctx, g1.ID, "human-reviewer"); err != nil {
		t.Fatalf("RevokeGrant() error = %v", err)
	}
	granted, err = s.GrantedScopes(ctx, "agent-a")
	if err != nil {
		t.Fatalf("GrantedScopes() after revoke error = %v", err)
	}
	results, err = s.SearchFacts(ctx, "fact", vec, fullDepth(granted), 10)
	if err != nil {
		t.Fatalf("SearchFacts() error = %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("SearchFacts() after revoking one of two required-scope grants = %+v, want none", results)
	}
}

func TestStagedDiffs_Get(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	vec := unitVector(6)
	d, _, err := s.ProposeDiff(ctx, "agent-a", "user's timezone is Australia/Melbourne", []string{"identity.basic"}, vec, nil, fullDepth([]string{"identity.basic"}))
	if err != nil {
		t.Fatalf("ProposeDiff() error = %v", err)
	}

	got, err := s.GetStagedDiff(ctx, d.ID)
	if err != nil {
		t.Fatalf("GetStagedDiff() error = %v", err)
	}
	if got.Content != d.Content {
		t.Errorf("GetStagedDiff().Content = %q, want %q", got.Content, d.Content)
	}

	if _, err := s.GetStagedDiff(ctx, "00000000-0000-0000-0000-000000000000"); err == nil {
		t.Fatal("GetStagedDiff() for nonexistent ID: want error, got nil")
	}
}

// TestStagedDiffs_ListPage_WalksEveryRowExactlyOnce is the boundary-case test
// the pagination ticket's self-review calls out explicitly: walk a full
// keyset-paginated listing with a page size smaller than the total row
// count, and confirm every row is seen exactly once — no skips (which an
// offset-based scheme would show if a row were removed from an earlier page
// mid-walk) and no duplicates (which a naive "created_at only" cursor could
// show for same-timestamp rows). It also exercises the "a row arrives
// between two poll ticks, right at the cursor" case: a new diff is proposed
// after the first page is fetched but before the walk finishes, and must
// show up only once — after every row that already existed when its own
// cursor position was captured, never skipped, never duplicated into an
// earlier page.
func TestStagedDiffs_ListPage_WalksEveryRowExactlyOnce(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	vec := unitVector(0)
	const total = 5
	ids := make([]string, 0, total+1)
	for i := 0; i < total; i++ {
		d, _, err := s.ProposeDiff(ctx, "agent-a", fmt.Sprintf("fact number %d", i), []string{"identity.basic"}, vec, nil, nil)
		if err != nil {
			t.Fatalf("ProposeDiff() error = %v", err)
		}
		ids = append(ids, d.ID)
	}

	seen := map[string]bool{}
	var cursor *ListCursor
	insertedMidWalk := false
	for page := 0; ; page++ {
		diffs, hasMore, err := s.ListStagedDiffsPage(ctx, DiffPending, 2, cursor)
		if err != nil {
			t.Fatalf("ListStagedDiffsPage() page %d error = %v", page, err)
		}
		for _, d := range diffs {
			if seen[d.ID] {
				t.Fatalf("ListStagedDiffsPage() returned id %s twice across pages", d.ID)
			}
			seen[d.ID] = true
		}

		// Simulate a diff proposed concurrently with the walk, right after the
		// first page was captured — it must not retroactively appear in a page
		// already returned, and must not be skipped once the walk reaches it.
		if page == 0 && !insertedMidWalk {
			nd, _, err := s.ProposeDiff(ctx, "agent-a", "fact proposed mid-walk", []string{"identity.basic"}, vec, nil, nil)
			if err != nil {
				t.Fatalf("ProposeDiff() (mid-walk) error = %v", err)
			}
			ids = append(ids, nd.ID)
			insertedMidWalk = true
		}

		if !hasMore {
			break
		}
		last := diffs[len(diffs)-1]
		cursor = &ListCursor{CreatedAt: last.CreatedAt, ID: last.ID}

		if page > total+2 {
			t.Fatal("ListStagedDiffsPage() walk did not terminate — hasMore stuck true")
		}
	}

	if len(seen) != len(ids) {
		t.Fatalf("ListStagedDiffsPage() walk saw %d distinct rows, want %d (ids=%v, seen=%v)", len(seen), len(ids), ids, seen)
	}
	for _, id := range ids {
		if !seen[id] {
			t.Errorf("ListStagedDiffsPage() walk never returned id %s", id)
		}
	}
}

// TestStagedDiffs_ListPage_LimitZeroOrNegativeRejected guards the same input
// contract internal/api's parseListLimit already enforces at the HTTP
// boundary — checked again here since ListStagedDiffsPage is a public Store
// method any future caller could reach directly with a bad limit.
func TestStagedDiffs_ListPage_LimitZeroOrNegativeRejected(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	if _, _, err := s.ListStagedDiffsPage(ctx, DiffPending, 0, nil); err == nil {
		t.Error("ListStagedDiffsPage() with limit=0: want error, got nil")
	}
	if _, _, err := s.ListStagedDiffsPage(ctx, DiffPending, -1, nil); err == nil {
		t.Error("ListStagedDiffsPage() with limit=-1: want error, got nil")
	}
}

// TestGrants_ListPage_WalksEveryRowExactlyOnce is ListStagedDiffsPage's
// sibling test for the newest-first, subject-scoped grants listing —
// confirming the same no-skip/no-duplicate property holds when the cursor
// comparison runs the opposite direction (created_at DESC).
func TestGrants_ListPage_WalksEveryRowExactlyOnce(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	const total = 5
	ids := make([]string, 0, total)
	for i := 0; i < total; i++ {
		g, err := s.CreateGrant(ctx, "agent-a", []string{fmt.Sprintf("scope.%d", i)}, "memory", "facts", nil, "human-reviewer")
		if err != nil {
			t.Fatalf("CreateGrant() error = %v", err)
		}
		ids = append(ids, g.ID)
	}

	seen := map[string]bool{}
	var cursor *ListCursor
	for page := 0; ; page++ {
		grants, hasMore, err := s.ListGrantsPage(ctx, "agent-a", 2, cursor)
		if err != nil {
			t.Fatalf("ListGrantsPage() page %d error = %v", page, err)
		}
		for _, g := range grants {
			if seen[g.ID] {
				t.Fatalf("ListGrantsPage() returned id %s twice across pages", g.ID)
			}
			seen[g.ID] = true
		}
		if !hasMore {
			break
		}
		last := grants[len(grants)-1]
		cursor = &ListCursor{CreatedAt: last.CreatedAt, ID: last.ID}

		if page > total+2 {
			t.Fatal("ListGrantsPage() walk did not terminate — hasMore stuck true")
		}
	}

	if len(seen) != total {
		t.Fatalf("ListGrantsPage() walk saw %d distinct rows, want %d", len(seen), total)
	}
	for _, id := range ids {
		if !seen[id] {
			t.Errorf("ListGrantsPage() walk never returned id %s", id)
		}
	}
}

func TestStagedDiffs_DedupeExactDuplicate(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	content := "user was born in Melbourne"
	vec := unitVector(2)

	d1, _, err := s.ProposeDiff(ctx, "agent-a", content, []string{"identity.basic"}, vec, nil, fullDepth([]string{"identity.basic"}))
	if err != nil {
		t.Fatalf("ProposeDiff() error = %v", err)
	}
	if _, err := s.CommitDiff(ctx, d1.ID, "human-reviewer", vec, ""); err != nil {
		t.Fatalf("CommitDiff() error = %v", err)
	}

	d2, _, err := s.ProposeDiff(ctx, "agent-a", content, []string{"identity.basic"}, vec, nil, fullDepth([]string{"identity.basic"}))
	if err != nil {
		t.Fatalf("ProposeDiff() (duplicate) error = %v", err)
	}
	if d2.DedupeVerdict == nil || *d2.DedupeVerdict != DedupeDuplicate {
		t.Fatalf("ProposeDiff() duplicate verdict = %v, want duplicate", d2.DedupeVerdict)
	}
	if d2.DedupeCandidateFactID == nil {
		t.Fatal("ProposeDiff() duplicate verdict but no candidate fact ID set")
	}
}

func TestStagedDiffs_DedupeNearMatchFlaggedAsContradiction(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	base := unitVector(3)
	near := nudge(base, 0.01) // small perturbation: close in cosine distance, different text

	d1, _, err := s.ProposeDiff(ctx, "agent-a", "user works as a software engineer", []string{"identity.professional"}, base, nil, fullDepth([]string{"identity.professional"}))
	if err != nil {
		t.Fatalf("ProposeDiff() error = %v", err)
	}
	if _, err := s.CommitDiff(ctx, d1.ID, "human-reviewer", base, ""); err != nil {
		t.Fatalf("CommitDiff() error = %v", err)
	}

	d2, _, err := s.ProposeDiff(ctx, "agent-a", "user works as a senior engineer", []string{"identity.professional"}, near, nil, fullDepth([]string{"identity.professional"}))
	if err != nil {
		t.Fatalf("ProposeDiff() (near match) error = %v", err)
	}
	if d2.DedupeVerdict == nil || *d2.DedupeVerdict != DedupeContradiction {
		t.Fatalf("ProposeDiff() near-match verdict = %v, want contradiction (flagged for review, not auto-merged)", d2.DedupeVerdict)
	}
}

func TestSearchFacts_ScopeIntersectionRequiresAllTags(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	vec := unitVector(4)
	d, _, err := s.ProposeDiff(ctx, "agent-a", "planning a wedding in March with partner", []string{"relationships.partner", "finances.budget"}, vec, nil, fullDepth([]string{"relationships.partner", "finances.budget"}))
	if err != nil {
		t.Fatalf("ProposeDiff() error = %v", err)
	}
	if _, err := s.CommitDiff(ctx, d.ID, "human-reviewer", vec, ""); err != nil {
		t.Fatalf("CommitDiff() error = %v", err)
	}

	// Only one of the two required scopes granted: must NOT be returned.
	partial, err := s.SearchFacts(ctx, "wedding", vec, fullDepth([]string{"relationships.partner"}), 10)
	if err != nil {
		t.Fatalf("SearchFacts() (partial grant) error = %v", err)
	}
	if len(partial) != 0 {
		t.Fatalf("SearchFacts() with only one of two required scopes granted = %+v, want none (intersection semantics)", partial)
	}

	// Both scopes granted: must be returned.
	full, err := s.SearchFacts(ctx, "wedding", vec, fullDepth([]string{"relationships.partner", "finances.budget"}), 10)
	if err != nil {
		t.Fatalf("SearchFacts() (full grant) error = %v", err)
	}
	if len(full) != 1 {
		t.Fatalf("SearchFacts() with both required scopes granted = %+v, want 1 result", full)
	}

	// A broader ancestor grant covering both dotted children: must also be returned.
	ancestor, err := s.SearchFacts(ctx, "wedding", vec, fullDepth([]string{"relationships", "finances"}), 10)
	if err != nil {
		t.Fatalf("SearchFacts() (ancestor grant) error = %v", err)
	}
	if len(ancestor) != 1 {
		t.Fatalf("SearchFacts() with ancestor grants = %+v, want 1 result", ancestor)
	}
}

func TestSearchFacts_EmptyQueryEmbeddingFallsBackToKeywordOnly(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	vec := unitVector(6)
	d, _, err := s.ProposeDiff(ctx, "agent-a", "user's favorite hiking trail is Overland Track", []string{"preferences.hiking"}, vec, nil, fullDepth([]string{"preferences.hiking"}))
	if err != nil {
		t.Fatalf("ProposeDiff() error = %v", err)
	}
	if _, err := s.CommitDiff(ctx, d.ID, "human-reviewer", vec, ""); err != nil {
		t.Fatalf("CommitDiff() error = %v", err)
	}

	// No query embedding — this is the degraded no-Embedder-configured mode. Must not
	// error (a bare $4 IS NOT NULL check without the ::vector cast previously failed
	// at prepare time with "could not determine data type of parameter"), and must
	// still find the fact via the keyword ranking alone.
	results, err := s.SearchFacts(ctx, "hiking", nil, fullDepth([]string{"preferences.hiking"}), 10)
	if err != nil {
		t.Fatalf("SearchFacts() with no query embedding: unexpected error = %v", err)
	}
	found := false
	for _, r := range results {
		if r.Content == "user's favorite hiking trail is Overland Track" {
			found = true
		}
	}
	if !found {
		t.Fatalf("SearchFacts() with no query embedding = %+v, want the keyword-matched fact", results)
	}
}

func TestSearchFacts_NoGrantsReturnsNothing(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	results, err := s.SearchFacts(ctx, "anything", unitVector(5), fullDepth(nil), 10)
	if err != nil {
		t.Fatalf("SearchFacts() error = %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("SearchFacts() with no granted scopes = %+v, want none", results)
	}
}

func TestSearchFacts_SummaryDepthRedactsContent(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	vec := unitVector(30)
	d, _, err := s.ProposeDiff(ctx, "agent-a", "user's favorite coffee is a flat white", []string{"preferences.coffee"}, vec, nil, fullDepth([]string{"preferences.coffee"}))
	if err != nil {
		t.Fatalf("ProposeDiff() error = %v", err)
	}
	if _, err := s.CommitDiff(ctx, d.ID, "human-reviewer", vec, "a stub summary of the coffee fact"); err != nil {
		t.Fatalf("CommitDiff() error = %v", err)
	}

	granted := []GrantedScope{{Scope: "preferences.coffee", Depth: "summary"}}
	results, err := s.SearchFacts(ctx, "coffee", vec, granted, 10)
	if err != nil {
		t.Fatalf("SearchFacts() error = %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("SearchFacts() = %+v, want 1 result", results)
	}
	got := results[0]
	if got.Depth != "summary" {
		t.Errorf("Depth = %q, want %q", got.Depth, "summary")
	}
	if got.Content != "" {
		t.Errorf("Content = %q, want empty at summary depth", got.Content)
	}
	if got.Summary != "a stub summary of the coffee fact" {
		t.Errorf("Summary = %q, want the committed summary", got.Summary)
	}
}

func TestSearchFacts_SummaryDepthWithNoSummaryFailsClosed(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	// Committed with summary = "" (stored as NULL) — simulates a pre-migration
	// fact or a Summarizer that returned nothing. A summary-depth read of it
	// must never fall back to Content; that would silently un-enforce the
	// redaction this depth exists to apply.
	vec := unitVector(31)
	d, _, err := s.ProposeDiff(ctx, "agent-a", "user's least favorite vegetable is celery", []string{"preferences.food"}, vec, nil, fullDepth([]string{"preferences.food"}))
	if err != nil {
		t.Fatalf("ProposeDiff() error = %v", err)
	}
	if _, err := s.CommitDiff(ctx, d.ID, "human-reviewer", vec, ""); err != nil {
		t.Fatalf("CommitDiff() error = %v", err)
	}

	granted := []GrantedScope{{Scope: "preferences.food", Depth: "summary"}}
	results, err := s.SearchFacts(ctx, "vegetable", vec, granted, 10)
	if err != nil {
		t.Fatalf("SearchFacts() error = %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("SearchFacts() = %+v, want 1 result", results)
	}
	got := results[0]
	if got.Content != "" {
		t.Errorf("Content = %q, want empty (must never fall back to full content when summary is NULL)", got.Content)
	}
	if got.Summary != "" {
		t.Errorf("Summary = %q, want empty (no summary was ever generated)", got.Summary)
	}
}

func TestSearchFacts_FactsAndFullDepthReturnContent(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	vec := unitVector(32)
	d, _, err := s.ProposeDiff(ctx, "agent-a", "user's timezone is Australia/Melbourne", []string{"identity.timezone"}, vec, nil, fullDepth([]string{"identity.timezone"}))
	if err != nil {
		t.Fatalf("ProposeDiff() error = %v", err)
	}
	if _, err := s.CommitDiff(ctx, d.ID, "human-reviewer", vec, "a stub summary"); err != nil {
		t.Fatalf("CommitDiff() error = %v", err)
	}

	for _, depth := range []string{"facts", "full"} {
		granted := []GrantedScope{{Scope: "identity.timezone", Depth: depth}}
		results, err := s.SearchFacts(ctx, "timezone", vec, granted, 10)
		if err != nil {
			t.Fatalf("SearchFacts() at depth %q error = %v", depth, err)
		}
		if len(results) != 1 {
			t.Fatalf("SearchFacts() at depth %q = %+v, want 1 result", depth, results)
		}
		got := results[0]
		if got.Depth != depth {
			t.Errorf("Depth = %q, want %q", got.Depth, depth)
		}
		if got.Content != "user's timezone is Australia/Melbourne" {
			t.Errorf("at depth %q, Content = %q, want the full fact content", depth, got.Content)
		}
		if got.Summary != "" {
			t.Errorf("at depth %q, Summary = %q, want empty (Content and Summary are mutually exclusive)", depth, got.Summary)
		}
	}
}

// The ticket this implements: "full" depth is supposed to add a fact's
// *provenance* on top of its content, not just be a synonym for "facts". This
// asserts that split end to end through the real SearchFacts pipeline, not
// just effectiveDepth's rank arithmetic.
func TestSearchFacts_FullDepthAddsProvenance_FactsDepthDoesNot(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	vec := unitVector(35)
	d, _, err := s.ProposeDiff(ctx, "agent-a", "user's favorite editor is neovim", []string{"preferences.tools"}, vec, nil, fullDepth([]string{"preferences.tools"}))
	if err != nil {
		t.Fatalf("ProposeDiff() error = %v", err)
	}
	fact, err := s.CommitDiff(ctx, d.ID, "human-reviewer", vec, "editor preference summary")
	if err != nil {
		t.Fatalf("CommitDiff() error = %v", err)
	}

	factsResults, err := s.SearchFacts(ctx, "editor", vec, []GrantedScope{{Scope: "preferences.tools", Depth: "facts"}}, 10)
	if err != nil {
		t.Fatalf("SearchFacts() at facts depth error = %v", err)
	}
	if len(factsResults) != 1 {
		t.Fatalf("SearchFacts() at facts depth = %+v, want 1 result", factsResults)
	}
	if factsResults[0].Provenance != nil {
		t.Errorf("Provenance at facts depth = %+v, want nil (provenance is a full-depth-only projection)", factsResults[0].Provenance)
	}

	fullResults, err := s.SearchFacts(ctx, "editor", vec, []GrantedScope{{Scope: "preferences.tools", Depth: "full"}}, 10)
	if err != nil {
		t.Fatalf("SearchFacts() at full depth error = %v", err)
	}
	if len(fullResults) != 1 {
		t.Fatalf("SearchFacts() at full depth = %+v, want 1 result", fullResults)
	}
	prov := fullResults[0].Provenance
	if prov == nil {
		t.Fatalf("Provenance at full depth = nil, want the approval trail")
	}
	if prov.SourceStagedDiffID != d.ID {
		t.Errorf("Provenance.SourceStagedDiffID = %q, want %q", prov.SourceStagedDiffID, d.ID)
	}
	if prov.DecidedBy == nil || *prov.DecidedBy != "human-reviewer" {
		t.Errorf("Provenance.DecidedBy = %v, want \"human-reviewer\"", prov.DecidedBy)
	}
	if prov.DecidedAt == nil {
		t.Error("Provenance.DecidedAt = nil, want the commit time")
	}
	if prov.SupersededBy != nil {
		t.Errorf("Provenance.SupersededBy = %v, want nil (fact is still current)", prov.SupersededBy)
	}
	if prov.InvalidAt != nil || prov.ExpiredAt != nil {
		t.Errorf("Provenance.{InvalidAt,ExpiredAt} = %v, %v, want both nil (fact is still current)", prov.InvalidAt, prov.ExpiredAt)
	}
	if fact.ID == "" {
		t.Fatal("CommitDiff() returned an empty fact ID")
	}
}

func TestSearchFacts_EffectiveDepthIntersectsAcrossFactTags(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	// A fact tagged with two scopes, each covered by exactly one grant, at
	// different depths. The fact is one indivisible blob: the LEAST
	// permissive per-tag result governs (intersection), so "summary" must
	// win overall even though the other tag alone was granted at "full".
	vec := unitVector(33)
	d, _, err := s.ProposeDiff(ctx, "agent-a", "planning a wedding in March with partner",
		[]string{"relationships.partner", "finances.budget"}, vec, nil, fullDepth([]string{"relationships.partner", "finances.budget"}))
	if err != nil {
		t.Fatalf("ProposeDiff() error = %v", err)
	}
	if _, err := s.CommitDiff(ctx, d.ID, "human-reviewer", vec, "wedding planning summary"); err != nil {
		t.Fatalf("CommitDiff() error = %v", err)
	}

	granted := []GrantedScope{
		{Scope: "relationships.partner", Depth: "summary"},
		{Scope: "finances.budget", Depth: "full"},
	}
	results, err := s.SearchFacts(ctx, "wedding", vec, granted, 10)
	if err != nil {
		t.Fatalf("SearchFacts() error = %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("SearchFacts() = %+v, want 1 result", results)
	}
	if got := results[0].Depth; got != "summary" {
		t.Errorf("Depth = %q, want %q (least permissive across the fact's two tags)", got, "summary")
	}
	if results[0].Content != "" {
		t.Errorf("Content = %q, want empty at the computed summary depth", results[0].Content)
	}
}

func TestSearchFacts_EffectiveDepthUnionsAcrossGrantsForOneTag(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	// A single-tag fact, covered by two active grants over that same tag at
	// different depths — e.g. an old broad grant and a newer narrower one.
	// Union across grants means the MORE permissive of the two wins: a stale
	// broad-depth grant already confers read access at all (strictly worse
	// than conferring it at greater depth), so it's not silently overridden
	// by a narrower grant existing alongside it — see effectiveDepth's doc
	// comment.
	vec := unitVector(34)
	d, _, err := s.ProposeDiff(ctx, "agent-a", "user's favorite coffee is a flat white", []string{"preferences.coffee"}, vec, nil, fullDepth([]string{"preferences.coffee"}))
	if err != nil {
		t.Fatalf("ProposeDiff() error = %v", err)
	}
	if _, err := s.CommitDiff(ctx, d.ID, "human-reviewer", vec, "coffee summary"); err != nil {
		t.Fatalf("CommitDiff() error = %v", err)
	}

	granted := []GrantedScope{
		{Scope: "preferences.coffee", Depth: "summary"},
		{Scope: "preferences.coffee", Depth: "full"},
	}
	results, err := s.SearchFacts(ctx, "coffee", vec, granted, 10)
	if err != nil {
		t.Fatalf("SearchFacts() error = %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("SearchFacts() = %+v, want 1 result", results)
	}
	if got := results[0].Depth; got != "full" {
		t.Errorf("Depth = %q, want %q (most permissive across the two grants covering this tag)", got, "full")
	}
	if results[0].Content != "user's favorite coffee is a flat white" {
		t.Errorf("Content = %q, want the full fact content", results[0].Content)
	}
}

func TestGrantedScopes_CapabilityGrantDoesNotAuthorizeMemoryRead(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	// A capability-kind grant (no depth concept, governs something like git
	// commit signing — see store.GrantKind) must not also authorize memory
	// reads/writes over the same scope string. Before the kind = 'memory'
	// filter, GrantedScopes unioned across every grant regardless of kind.
	if _, err := s.CreateGrant(ctx, "agent-a", []string{"git.sign:github.com/abradner/chuvar"}, "capability", "", nil, "human-reviewer"); err != nil {
		t.Fatalf("CreateGrant() (capability) error = %v", err)
	}

	granted, err := s.GrantedScopes(ctx, "agent-a")
	if err != nil {
		t.Fatalf("GrantedScopes() error = %v", err)
	}
	if len(granted) != 0 {
		t.Fatalf("GrantedScopes() with only a capability-kind grant = %v, want none (capability grants must not authorize memory reads)", granted)
	}

	depths, err := s.GrantedScopeDepths(ctx, "agent-a")
	if err != nil {
		t.Fatalf("GrantedScopeDepths() error = %v", err)
	}
	if len(depths) != 0 {
		t.Fatalf("GrantedScopeDepths() with only a capability-kind grant = %+v, want none", depths)
	}
}

func TestGetFact(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	vec := unitVector(26)
	d, _, err := s.ProposeDiff(ctx, "agent-a", "user's favorite season is autumn", []string{"preferences.season"}, vec, nil, fullDepth([]string{"preferences.season"}))
	if err != nil {
		t.Fatalf("ProposeDiff() error = %v", err)
	}
	fact, err := s.CommitDiff(ctx, d.ID, "human-reviewer", vec, "")
	if err != nil {
		t.Fatalf("CommitDiff() error = %v", err)
	}

	got, err := s.GetFact(ctx, fact.ID)
	if err != nil {
		t.Fatalf("GetFact() error = %v", err)
	}
	if got.Content != fact.Content {
		t.Errorf("GetFact().Content = %q, want %q", got.Content, fact.Content)
	}
	if len(got.Scopes) != 1 || got.Scopes[0] != "preferences.season" {
		t.Errorf("GetFact().Scopes = %v, want [preferences.season]", got.Scopes)
	}

	if _, err := s.GetFact(ctx, "00000000-0000-0000-0000-000000000000"); err == nil {
		t.Fatal("GetFact() for nonexistent ID: want error, got nil")
	}
}

func TestAuditLog_Insert(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()

	if err := s.LogAudit(ctx, "read", "agent-a", nil, nil, nil, nil, []string{"identity.basic"}, nil); err != nil {
		t.Fatalf("LogAudit() error = %v", err)
	}

	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE event_type = 'read' AND subject = 'agent-a'`).Scan(&count); err != nil {
		t.Fatalf("querying audit_log: %v", err)
	}
	if count != 1 {
		t.Fatalf("audit_log rows = %d, want 1", count)
	}
}

func TestProposeDiff_DedupeCandidateSearchScopedToProposerGrants(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	// A fact committed under a scope the second proposer has no grant for.
	vec := unitVector(20)
	content := "user's medical condition is confidential"
	d, _, err := s.ProposeDiff(ctx, "agent-a", content, []string{"identity.medical"}, vec, nil, fullDepth([]string{"identity.medical"}))
	if err != nil {
		t.Fatalf("ProposeDiff() error = %v", err)
	}
	if _, err := s.CommitDiff(ctx, d.ID, "human-reviewer", vec, ""); err != nil {
		t.Fatalf("CommitDiff() error = %v", err)
	}

	// A second proposer submits byte-identical content, but is only granted an
	// unrelated scope. Without scope-filtering the dedupe search, this would come
	// back as "duplicate" with the first fact's ID attached — telling an
	// ungranted caller that a fact with this exact content exists, and handing it
	// a fact ID it could then try to use as a supersession target. Found in review.
	d2, _, err := s.ProposeDiff(ctx, "agent-b", content, []string{"preferences.coffee"}, vec, nil, fullDepth([]string{"preferences.coffee"}))
	if err != nil {
		t.Fatalf("ProposeDiff() (ungranted proposer) error = %v", err)
	}
	if d2.DedupeVerdict == nil || *d2.DedupeVerdict != DedupeNovel {
		t.Fatalf("ProposeDiff() dedupe verdict for an ungranted proposer = %v, want novel (candidate outside their grants must not leak)", d2.DedupeVerdict)
	}
	if d2.DedupeCandidateFactID != nil {
		t.Fatalf("ProposeDiff() leaked candidate fact ID %s to an ungranted proposer", *d2.DedupeCandidateFactID)
	}
}

// TestProposeDiff_SummaryDepthDedupeDisclosureIsRedacted is the regression
// test for issue #83: a proposer whose effective depth over a matched
// candidate is "summary" must not be able to use the dedupe verdict/candidate
// ID as a guess-and-confirm oracle over that fact's exact content — while the
// dedupe COMPARISON itself must still see the full-fidelity content (dedupe
// correctness must not regress just because disclosure is redacted; that
// trade was explicitly rejected for this fix).
//
// Three proposals against the same seeded fact, same summary-depth grant:
//   - an exact-content guess,
//   - a near-but-not-identical guess (would be "contradiction" at full depth),
//   - an unrelated guess (genuinely "novel").
//
// The first two must be INDISTINGUISHABLE to the proposer (both
// DedupeNeedsReview, no ID) — that collapse is what closes the oracle: if
// exact and near guesses produced different disclosures, an adversary could
// still binary-search toward the exact string one character at a time. The
// third must stay "novel", proving the redaction doesn't just return one
// constant value regardless of match quality.
func TestProposeDiff_SummaryDepthDedupeDisclosureIsRedacted(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	vec := unitVector(40)
	content := "user's blood type is O+"
	seed, _, err := s.ProposeDiff(ctx, "agent-a", content, []string{"identity.medical"}, vec, nil, fullDepth([]string{"identity.medical"}))
	if err != nil {
		t.Fatalf("ProposeDiff() (seed) error = %v", err)
	}
	fact, err := s.CommitDiff(ctx, seed.ID, "human-reviewer", vec, "a stub summary")
	if err != nil {
		t.Fatalf("CommitDiff() error = %v", err)
	}

	summaryOnly := []GrantedScope{{Scope: "identity.medical", Depth: "summary"}}

	// Exact guess.
	exact, exactDisclosure, err := s.ProposeDiff(ctx, "agent-guesser", content, []string{"identity.medical"}, vec, nil, summaryOnly)
	if err != nil {
		t.Fatalf("ProposeDiff() (exact guess) error = %v", err)
	}
	// The STORED diff (what the human reviewer sees via internal/api) must keep
	// the true, unredacted verdict and ID — this is what proves dedupe
	// correctness against a fact the proposer can't fully read did not regress.
	if exact.DedupeVerdict == nil || *exact.DedupeVerdict != DedupeDuplicate {
		t.Fatalf("stored (reviewer-facing) verdict for exact guess = %v, want duplicate", exact.DedupeVerdict)
	}
	if exact.DedupeCandidateFactID == nil || *exact.DedupeCandidateFactID != fact.ID {
		t.Fatalf("stored (reviewer-facing) candidate ID = %v, want %s", exact.DedupeCandidateFactID, fact.ID)
	}
	// The PROPOSER-facing disclosure must NOT confirm the exact match.
	if exactDisclosure.Verdict != DedupeNeedsReview {
		t.Fatalf("disclosure verdict for exact guess at summary depth = %q, want %q (must not confirm exact content)", exactDisclosure.Verdict, DedupeNeedsReview)
	}
	if exactDisclosure.CandidateFactID != nil {
		t.Fatalf("disclosure leaked candidate fact ID %s to a summary-depth proposer", *exactDisclosure.CandidateFactID)
	}

	// Near (but not identical) guess — true verdict is "contradiction".
	near := nudge(vec, 0.01)
	nearGuess, nearDisclosure, err := s.ProposeDiff(ctx, "agent-guesser", "user's blood type is maybe O+ or O-", []string{"identity.medical"}, near, nil, summaryOnly)
	if err != nil {
		t.Fatalf("ProposeDiff() (near guess) error = %v", err)
	}
	if nearGuess.DedupeVerdict == nil || *nearGuess.DedupeVerdict != DedupeContradiction {
		t.Fatalf("stored (reviewer-facing) verdict for near guess = %v, want contradiction", nearGuess.DedupeVerdict)
	}
	if nearDisclosure.Verdict != DedupeNeedsReview || nearDisclosure.CandidateFactID != nil {
		t.Fatalf("disclosure for near guess = %+v, want {needs_review, nil} (must be indistinguishable from the exact-match disclosure above)", nearDisclosure)
	}

	// Unrelated guess — must still come back "novel": the redaction narrows
	// what's disclosed about a MATCH, it must not blur every outcome together.
	_, wrongDisclosure, err := s.ProposeDiff(ctx, "agent-guesser", "user prefers window seats", []string{"identity.medical"}, unitVector(41), nil, summaryOnly)
	if err != nil {
		t.Fatalf("ProposeDiff() (unrelated guess) error = %v", err)
	}
	if wrongDisclosure.Verdict != DedupeNovel || wrongDisclosure.CandidateFactID != nil {
		t.Fatalf("disclosure for an unrelated guess = %+v, want {novel, nil}", wrongDisclosure)
	}
}

// TestProposeDiff_FactsAndFullDepthDisclosureMatchesStoredVerdict is the
// honest-agent-experience counterpart to the summary-depth test above: a
// proposer whose effective depth over the matched candidate is "facts" or
// "full" already has full read access to that fact's exact content via
// SearchFacts (facts.go's effectiveDepth only redacts Content at "summary" —
// see SearchFacts' own doc comment), so ProposeDiff must NOT redact the
// disclosure for it — the true verdict and candidate ID cross a boundary the
// read path already opened, not a new one. Depth-gating this too would be
// pure honest-caller degradation (losing the real self-correction value
// CLAUDE.md principle 11 calls out) with no matching security benefit.
func TestProposeDiff_FactsAndFullDepthDisclosureMatchesStoredVerdict(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	for i, depth := range []string{"facts", "full"} {
		vec := unitVector(42 + i)
		content := fmt.Sprintf("user's favorite number is %d", 42+i)
		seed, _, err := s.ProposeDiff(ctx, "agent-a", content, []string{"preferences.number"}, vec, nil, fullDepth([]string{"preferences.number"}))
		if err != nil {
			t.Fatalf("ProposeDiff() (seed, depth=%s) error = %v", depth, err)
		}
		fact, err := s.CommitDiff(ctx, seed.ID, "human-reviewer", vec, "a stub summary")
		if err != nil {
			t.Fatalf("CommitDiff() (depth=%s) error = %v", depth, err)
		}

		granted := []GrantedScope{{Scope: "preferences.number", Depth: depth}}
		_, disclosure, err := s.ProposeDiff(ctx, "agent-guesser", content, []string{"preferences.number"}, vec, nil, granted)
		if err != nil {
			t.Fatalf("ProposeDiff() (guess, depth=%s) error = %v", depth, err)
		}
		if disclosure.Verdict != DedupeDuplicate {
			t.Errorf("disclosure verdict at depth %q = %q, want %q (this depth already exposes full content via SearchFacts)", depth, disclosure.Verdict, DedupeDuplicate)
		}
		if disclosure.CandidateFactID == nil || *disclosure.CandidateFactID != fact.ID {
			t.Errorf("disclosure candidate ID at depth %q = %v, want %s", depth, disclosure.CandidateFactID, fact.ID)
		}
	}
}

// TestProposeDiff_DisclosureDepthUsesCandidateScopesNotProposalScopes is the
// regression test for the single most important bypass of issue #83's fix:
// disclosureForProposer must compute effective depth over the MATCHED
// CANDIDATE FACT's own scopes, never over the scopes the proposer chose to
// tag its own guess with. Those are two different, attacker-controlled-vs-not
// things that happen to both be named "scopes" nearby in the code, which is
// exactly the kind of mixup a future refactor could make silently.
//
// The attack this guards against: hold a full-depth grant on scope X and only
// a summary-depth grant on scope Y. A real fact lives in scope Y. Propose a
// guess of that fact's content but tag the PROPOSAL itself with scope X (the
// one held at full depth) instead of Y. If depth were ever computed from the
// proposal's own scopes instead of the candidate's, X's full depth would win
// and the redaction in disclosureForProposer would never trigger — the
// pre-#83 oracle (true verdict + candidate fact ID) would be back, despite
// the proposer never having more than summary-depth visibility into the fact
// that actually matched.
//
// X ("billing.invoices") and Y ("identity.medical") are chosen so neither
// covers the other under scope.Covers' ancestor-match rule (different top-
// level segments) — see scope.go's opCovers. A fixture using e.g.
// "projects"/"projects.alpha" would accidentally test nothing, since the
// broader scope would legitimately cover the narrower one.
func TestProposeDiff_DisclosureDepthUsesCandidateScopesNotProposalScopes(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	const (
		fullScope    = "billing.invoices" // attacker holds this at "full"
		summaryScope = "identity.medical" // attacker holds this at "summary"; the real fact lives here
	)

	vec := unitVector(50)
	content := "user's blood type is AB-"
	seed, _, err := s.ProposeDiff(ctx, "agent-a", content, []string{summaryScope}, vec, nil, fullDepth([]string{summaryScope}))
	if err != nil {
		t.Fatalf("ProposeDiff() (seed) error = %v", err)
	}
	fact, err := s.CommitDiff(ctx, seed.ID, "human-reviewer", vec, "a stub summary")
	if err != nil {
		t.Fatalf("CommitDiff() error = %v", err)
	}

	attackerGrants := []GrantedScope{
		{Scope: fullScope, Depth: "full"},
		{Scope: summaryScope, Depth: "summary"},
	}

	// The attacker's guess matches the seeded fact's exact content, but the
	// PROPOSAL is tagged with fullScope, not summaryScope — the scope the
	// matched fact actually lives under, and the only one the attacker holds
	// merely a summary-depth grant on.
	guess, disclosure, err := s.ProposeDiff(ctx, "agent-guesser", content, []string{fullScope}, vec, nil, attackerGrants)
	if err != nil {
		t.Fatalf("ProposeDiff() (guess) error = %v", err)
	}

	// The stored (reviewer-facing) verdict must still be the TRUE one — dedupe
	// correctness against a fact the proposer can't fully read must not
	// regress just because disclosure is redacted.
	if guess.DedupeVerdict == nil || *guess.DedupeVerdict != DedupeDuplicate {
		t.Fatalf("stored (reviewer-facing) verdict = %v, want duplicate", guess.DedupeVerdict)
	}
	if guess.DedupeCandidateFactID == nil || *guess.DedupeCandidateFactID != fact.ID {
		t.Fatalf("stored (reviewer-facing) candidate ID = %v, want %s", guess.DedupeCandidateFactID, fact.ID)
	}

	// The proposer-facing disclosure must be redacted despite the proposal
	// being tagged with fullScope: the candidate fact's own scope
	// (summaryScope) is what must govern the redaction decision, not the tag
	// the proposer chose to put on its own guess.
	if disclosure.Verdict != DedupeNeedsReview {
		t.Fatalf("disclosure verdict = %q, want %q (tagging the proposal with a full-depth scope must not launder the candidate's own summary-depth scope)", disclosure.Verdict, DedupeNeedsReview)
	}
	if disclosure.CandidateFactID != nil {
		t.Fatalf("disclosure leaked candidate fact ID %s via a proposal tagged with an unrelated full-depth scope", *disclosure.CandidateFactID)
	}
}

func TestProposeDiff_TargetFactOutsideProposerGrantsRejected(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	vec := unitVector(21)
	d, _, err := s.ProposeDiff(ctx, "agent-a", "a fact agent-b has no grant for", []string{"identity.medical"}, vec, nil, fullDepth([]string{"identity.medical"}))
	if err != nil {
		t.Fatalf("ProposeDiff() error = %v", err)
	}
	fact, err := s.CommitDiff(ctx, d.ID, "human-reviewer", vec, "")
	if err != nil {
		t.Fatalf("CommitDiff() error = %v", err)
	}

	// agent-b tries to target that fact for supersession despite having no grant
	// covering its scope — e.g. an ID it guessed, brute-forced, or obtained via
	// the dedupe candidate leak this test's sibling guards against. Must be
	// rejected before ever staging: an approval UI that doesn't show the
	// replacement target (a separate, real gap of its own) would otherwise let a
	// human unknowingly approve superseding a fact they never meant to touch.
	_, _, err = s.ProposeDiff(ctx, "agent-b", "innocuous-looking replacement content",
		[]string{"preferences.coffee"}, unitVector(22), &fact.ID, fullDepth([]string{"preferences.coffee"}))
	if err == nil {
		t.Fatal("ProposeDiff() targeting a fact outside the proposer's grants: want error, got nil")
	}
}

func TestCommitDiff_RejectsIfIdenticalContentCommittedSinceStaging(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	content := "user prefers window seats"
	vec := unitVector(23)

	// Both proposals are staged while neither has committed yet, so both
	// legitimately see "novel" at stage time — the dedupe verdict computed once
	// at staging can't catch this. Only a re-check at commit time can.
	d1, _, err := s.ProposeDiff(ctx, "agent-a", content, []string{"preferences.seating"}, vec, nil, fullDepth([]string{"preferences.seating"}))
	if err != nil {
		t.Fatalf("ProposeDiff() (d1) error = %v", err)
	}
	d2, _, err := s.ProposeDiff(ctx, "agent-a", content, []string{"preferences.seating"}, vec, nil, fullDepth([]string{"preferences.seating"}))
	if err != nil {
		t.Fatalf("ProposeDiff() (d2) error = %v", err)
	}
	if d1.DedupeVerdict == nil || *d1.DedupeVerdict != DedupeNovel {
		t.Fatalf("d1 verdict = %v, want novel", d1.DedupeVerdict)
	}
	if d2.DedupeVerdict == nil || *d2.DedupeVerdict != DedupeNovel {
		t.Fatalf("d2 verdict = %v, want novel (neither has committed yet)", d2.DedupeVerdict)
	}

	if _, err := s.CommitDiff(ctx, d1.ID, "human-reviewer", vec, ""); err != nil {
		t.Fatalf("CommitDiff() (d1) error = %v", err)
	}
	if _, err := s.CommitDiff(ctx, d2.ID, "human-reviewer", vec, ""); err == nil {
		t.Fatal("CommitDiff() (d2) committing identical content after d1 already committed it: want error, got nil")
	}
}

func TestCommitDiff_LogsAuditEventAtomically(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()

	vec := unitVector(24)
	d, _, err := s.ProposeDiff(ctx, "agent-a", "user's preferred airline is Qantas", []string{"preferences.travel"}, vec, nil, fullDepth([]string{"preferences.travel"}))
	if err != nil {
		t.Fatalf("ProposeDiff() error = %v", err)
	}
	fact, err := s.CommitDiff(ctx, d.ID, "human-reviewer", vec, "")
	if err != nil {
		t.Fatalf("CommitDiff() error = %v", err)
	}

	var count int
	if err := pool.QueryRow(ctx,
		`SELECT count(*) FROM audit_log WHERE event_type = 'diff_committed' AND fact_id = $1 AND subject = 'human-reviewer'`,
		fact.ID,
	).Scan(&count); err != nil {
		t.Fatalf("querying audit_log: %v", err)
	}
	if count != 1 {
		t.Fatalf("audit_log rows for diff_committed = %d, want 1 (mutation and audit row must commit atomically)", count)
	}
}

func TestCreateGrant_LogsAuditEventAtomically(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()

	g, err := s.CreateGrant(ctx, "agent-a", []string{"identity.basic"}, "memory", "facts", nil, "human-reviewer")
	if err != nil {
		t.Fatalf("CreateGrant() error = %v", err)
	}

	var count int
	if err := pool.QueryRow(ctx,
		`SELECT count(*) FROM audit_log WHERE event_type = 'grant_created' AND grant_id = $1 AND subject = 'human-reviewer'`,
		g.ID,
	).Scan(&count); err != nil {
		t.Fatalf("querying audit_log: %v", err)
	}
	if count != 1 {
		t.Fatalf("audit_log rows for grant_created = %d, want 1", count)
	}
}

func TestRejectDiff_LogsAuditEventAtomically(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()

	vec := unitVector(25)
	d, _, err := s.ProposeDiff(ctx, "agent-a", "a proposal that will be rejected", []string{"identity.basic"}, vec, nil, fullDepth([]string{"identity.basic"}))
	if err != nil {
		t.Fatalf("ProposeDiff() error = %v", err)
	}
	if err := s.RejectDiff(ctx, d.ID, "human-reviewer"); err != nil {
		t.Fatalf("RejectDiff() error = %v", err)
	}

	var count int
	if err := pool.QueryRow(ctx,
		`SELECT count(*) FROM audit_log WHERE event_type = 'diff_rejected' AND staged_diff_id = $1 AND subject = 'human-reviewer'`,
		d.ID,
	).Scan(&count); err != nil {
		t.Fatalf("querying audit_log: %v", err)
	}
	if count != 1 {
		t.Fatalf("audit_log rows for diff_rejected = %d, want 1", count)
	}
}

// fullDepth wraps a flat scope list as GrantedScope pairs all at "full" depth —
// the pre-PR-4 behavior every test above this line was written against before
// depth enforcement existed. Tests that care about depth itself build
// []GrantedScope directly instead of going through this helper.
func fullDepth(scopes []string) []GrantedScope {
	out := make([]GrantedScope, len(scopes))
	for i, s := range scopes {
		out[i] = GrantedScope{Scope: s, Depth: "full"}
	}
	return out
}

// unitVector returns a deterministic unit vector distinct per seed, for tests that
// need precise control over embedding distances rather than the Stub embedder's
// text-derived (and only loosely controllable) output.
func unitVector(seed int) []float32 {
	vec := make([]float32, 384)
	vec[seed%384] = 1.0
	return vec
}

// nudge perturbs a unit vector slightly and re-normalizes, producing a vector with
// small (but nonzero) cosine distance from base. The perturbed index is computed
// relative to base's own nonzero entry (unitVector's seed%384), not a fixed index —
// a fixed index only nudges the intended component by coincidence when the base
// vector happens to peak elsewhere, and silently stops perturbing anything
// meaningful if a caller ever passes a base with its peak at that fixed index.
func nudge(base []float32, amount float32) []float32 {
	peak := 0
	for i, v := range base {
		if v != 0 {
			peak = i
			break
		}
	}
	perturbIdx := (peak + 1) % len(base)

	out := make([]float32, len(base))
	var sumSquares float32
	for i, v := range base {
		nv := v
		if i == perturbIdx {
			nv += amount
		}
		out[i] = nv
		sumSquares += nv * nv
	}
	norm := float32(1.0)
	if sumSquares > 0 {
		norm = sqrt32(sumSquares)
	}
	for i := range out {
		out[i] /= norm
	}
	return out
}

func sqrt32(v float32) float32 {
	// avoid importing math just for one call site here at test scope
	x := v
	for range 20 {
		x = 0.5 * (x + v/x)
	}
	return x
}
