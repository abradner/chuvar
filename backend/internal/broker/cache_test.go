package broker

import (
	"bytes"
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestCache_LoadAndLookup(t *testing.T) {
	pool := testPool(t)
	fx := insertCapabilityGrant(t, pool, "agent-a", "agent@example.com",
		[]string{"git.sign:github.com/abradner/chuvar"}, nil)

	c := NewCache(pool)
	if err := c.Load(context.Background()); err != nil {
		t.Fatalf("Load: %v", err)
	}

	e, ok := c.Lookup(fx.Token)
	if !ok {
		t.Fatal("Lookup(valid token): ok = false, want true")
	}
	if e.GrantID != fx.GrantID {
		t.Errorf("GrantID = %q, want %q", e.GrantID, fx.GrantID)
	}
	if e.CommitterEmail != "agent@example.com" {
		t.Errorf("CommitterEmail = %q", e.CommitterEmail)
	}
	if len(e.Scopes) != 1 || e.Scopes[0] != "git.sign:github.com/abradner/chuvar" {
		t.Errorf("Scopes = %v", e.Scopes)
	}
}

// TestCache_Load_SkipsGrantWithInvalidStoredScope exercises Load's
// scope.Validate error branch: grant_scopes has no CHECK constraint
// enforcing scope.Validate's grammar (scope is plain TEXT, per AGENTS.md
// §3.4 — "don't hardcode the taxonomy"), so a row that somehow bypassed
// application-level validation is a real, if unlikely, state the cache must
// not crash or refuse everything else over. One bad grant is logged and
// skipped; every other grant still loads.
func TestCache_Load_SkipsGrantWithInvalidStoredScope(t *testing.T) {
	pool := testPool(t)
	bad := insertCapabilityGrant(t, pool, "agent-bad", "bad@example.com", nil, nil)
	// grant_scopes has no format constraint at the DB level — insert an
	// invalid scope directly, bypassing scope.Validate entirely, the way a
	// hypothetical future writer with a bug could.
	if _, err := pool.Exec(context.Background(),
		`INSERT INTO grant_scopes (grant_id, scope) VALUES ($1, $2)`, bad.GrantID, "Not A Valid Scope!"); err != nil {
		t.Fatalf("inserting invalid scope fixture: %v", err)
	}
	good := insertCapabilityGrant(t, pool, "agent-good", "good@example.com", []string{"git.sign:github.com/abradner/chuvar"}, nil)

	c := NewCache(pool)
	if err := c.Load(context.Background()); err != nil {
		t.Fatalf("Load: %v (must not fail the whole load over one bad row)", err)
	}

	if _, ok := c.Lookup(bad.Token); ok {
		t.Error("Lookup(token for the invalid-scope grant): ok = true, want false (skipped)")
	}
	if _, ok := c.Lookup(good.Token); !ok {
		t.Error("Lookup(token for the unrelated valid grant): ok = false, want true (unaffected by the bad row)")
	}
}

// TestCache_Load_SkipsUntargetedCapabilityScope exercises the require-target
// half of parseScopes specifically — distinct from
// TestCache_Load_SkipsGrantWithInvalidStoredScope above, which covers a
// scope that fails even the base scope.Validate grammar check. "git.sign"
// alone is syntactically well-formed (scope.Validate accepts it — it's
// exactly what a memory scope looks like) but is not a valid *capability*
// scope per the 2026-08-09 require-target decision
// (docs/capability-broker.md): scope.ValidateCapability rejects it, and
// parseScopes must too. No capability-grant creation surface exists yet
// (#96) to have refused this at write time, so a grant row seeded directly
// (a fixture, or an operator's psql — exactly the scenario
// scope.ValidateCapability's doc comment names) is the realistic way this
// state reaches the cache. The grant must be refused loudly (logged) and
// treated as absent — the resulting Cache.Lookup miss is what makes the
// broker answer NO_GRANT rather than caching a grant that could never
// legitimately match any request checkScope would accept (checkScope
// itself requires every *request* scope to carry a target too — see
// TestBroker_Sign_UntargetedCapabilityGrantNeverCached for the same
// scenario proven at the Broker level, and that test's doc comment for why
// NO_GRANT, not SCOPE_DENIED, is the correct code here).
func TestCache_Load_SkipsUntargetedCapabilityScope(t *testing.T) {
	pool := testPool(t)
	bad := insertCapabilityGrant(t, pool, "agent-bad", "bad@example.com", []string{"git.sign"}, nil)
	good := insertCapabilityGrant(t, pool, "agent-good", "good@example.com", []string{"git.sign:github.com/abradner/chuvar"}, nil)

	c := NewCache(pool)
	if err := c.Load(context.Background()); err != nil {
		t.Fatalf("Load: %v (must not fail the whole load over one untargeted grant)", err)
	}

	if _, ok := c.Lookup(bad.Token); ok {
		t.Error("Lookup(token for the untargeted-scope grant): ok = true, want false (skipped)")
	}
	if _, ok := c.Lookup(good.Token); !ok {
		t.Error("Lookup(token for the unrelated targeted grant): ok = false, want true (unaffected by the untargeted row)")
	}
}

func TestCache_Lookup_UnknownTokenRejected(t *testing.T) {
	pool := testPool(t)
	insertCapabilityGrant(t, pool, "agent-a", "agent@example.com", []string{"git.sign:github.com/abradner/chuvar"}, nil)

	c := NewCache(pool)
	if err := c.Load(context.Background()); err != nil {
		t.Fatalf("Load: %v", err)
	}

	if _, ok := c.Lookup("not-a-real-token"); ok {
		t.Fatal("Lookup(unknown token): ok = true, want false")
	}
}

func TestCache_Lookup_ExpiredGrantExcluded(t *testing.T) {
	pool := testPool(t)
	past := -time.Hour
	fx := insertCapabilityGrant(t, pool, "agent-a", "agent@example.com", []string{"git.sign:github.com/abradner/chuvar"}, &past)

	c := NewCache(pool)
	if err := c.Load(context.Background()); err != nil {
		t.Fatalf("Load: %v", err)
	}

	// Excluded at Load time by the query itself (expires_at > now()).
	if _, ok := c.Lookup(fx.Token); ok {
		t.Fatal("Lookup(token for an already-expired grant): ok = true, want false")
	}
}

// TestCache_Lookup_ExpiresBetweenRefreshes is the case Entry.expired's doc
// comment describes: a grant that was active when Load ran, but whose
// expiry has since passed, before any refresh has happened. Lookup must
// still deny it — expiry is enforced live, not merely at load time.
//
// The lookups run on synctest's clock, which moves only when the test sleeps,
// so no amount of load can expire the grant early. Loading stays outside: a
// database connection cannot be used in there.
func TestCache_Lookup_ExpiresBetweenRefreshes(t *testing.T) {
	pool := testPool(t)
	ttl := time.Hour
	fx := insertCapabilityGrant(t, pool, "agent-a", "agent@example.com", []string{"git.sign:github.com/abradner/chuvar"}, &ttl)

	c := NewCache(pool)
	if err := c.Load(context.Background()); err != nil {
		t.Fatalf("Load: %v", err)
	}

	expiry := fx.ExpiresAt.Truncate(time.Microsecond) // what Postgres keeps
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(time.Until(expiry) - time.Microsecond)
		if _, ok := c.Lookup(fx.Token); !ok {
			t.Fatal("Lookup just before the grant's expiry: ok = false, want true")
		}

		time.Sleep(time.Microsecond)
		if _, ok := c.Lookup(fx.Token); ok {
			t.Fatal("Lookup at the grant's expiry (no reload in between): ok = true, want false")
		}
	})
}

func TestCache_Lookup_RevokedGrantExcludedAfterReload(t *testing.T) {
	pool := testPool(t)
	fx := insertCapabilityGrant(t, pool, "agent-a", "agent@example.com", []string{"git.sign:github.com/abradner/chuvar"}, nil)

	c := NewCache(pool)
	if err := c.Load(context.Background()); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if _, ok := c.Lookup(fx.Token); !ok {
		t.Fatal("Lookup before revocation: ok = false, want true")
	}

	revokeGrant(t, pool, fx.GrantID)
	if err := c.Load(context.Background()); err != nil {
		t.Fatalf("Load (reload after revoke): %v", err)
	}

	if _, ok := c.Lookup(fx.Token); ok {
		t.Fatal("Lookup after revoke+reload: ok = true, want false")
	}
}

func TestCache_Remove_DropsEntryWithoutReload(t *testing.T) {
	pool := testPool(t)
	fx := insertCapabilityGrant(t, pool, "agent-a", "agent@example.com", []string{"git.sign:github.com/abradner/chuvar"}, nil)

	c := NewCache(pool)
	if err := c.Load(context.Background()); err != nil {
		t.Fatalf("Load: %v", err)
	}

	c.Remove(fx.GrantID)

	if _, ok := c.Lookup(fx.Token); ok {
		t.Fatal("Lookup after Remove: ok = true, want false")
	}
}

func TestCache_Remove_UnknownGrantIDIsNoOp(t *testing.T) {
	c := NewCache(nil)
	c.Remove("00000000-0000-0000-0000-000000000000") // must not panic
}

// TestCache_StaleReloadCannotResurrectRevokedGrant reproduces, step by
// deterministic step, the interleaving Watch makes possible: a periodic
// reload's query snapshot is taken *before* a revocation commits, but its
// map swap lands *after* the LISTEN/NOTIFY path's Remove already evicted
// the grant. Without the tombstone pass in apply, the stale swap silently
// reinstates the revoked grant's signing token until the next reload —
// violating success criterion 4 ("afterwards the agent holds nothing that
// still works") for up to a full reconcile interval. Uses the real
// loadCapabilityGrants/Remove/apply code paths, sequenced by hand.
func TestCache_StaleReloadCannotResurrectRevokedGrant(t *testing.T) {
	pool := testPool(t)
	fx := insertCapabilityGrant(t, pool, "agent-a", "agent@example.com", []string{"git.sign:github.com/abradner/chuvar"}, nil)

	c := NewCache(pool)
	if err := c.Load(context.Background()); err != nil {
		t.Fatalf("Load: %v", err)
	}

	// 1. A concurrent reload's query snapshot, taken while the grant is
	// still active — exactly what loadCapabilityGrants inside Load reads.
	staleRows, err := loadCapabilityGrants(context.Background(), pool)
	if err != nil {
		t.Fatalf("loadCapabilityGrants: %v", err)
	}

	// 2. The revocation commits, and the NOTIFY-triggered path evicts it.
	revokeGrant(t, pool, fx.GrantID)
	c.Remove(fx.GrantID)
	if _, ok := c.Lookup(fx.Token); ok {
		t.Fatal("Lookup after Remove: ok = true, want false")
	}

	// 3. The stale snapshot's map-build-and-swap lands — the same apply
	// step Load runs on the snapshot it read.
	c.apply(staleRows)

	if _, ok := c.Lookup(fx.Token); ok {
		t.Fatal("a stale reload resurrected a revoked grant's signing token")
	}
}

// TestCache_Remove_TombstonesGrantTheCacheNeverHeld covers Remove's
// unconditional-tombstone branch: a revocation NOTIFY can arrive for a
// grant this cache has never loaded (created and revoked while a reload's
// query was in flight), and the in-flight snapshot — which does contain it
// — must still not introduce it.
func TestCache_Remove_TombstonesGrantTheCacheNeverHeld(t *testing.T) {
	c := NewCache(nil) // no database: apply/Remove/Lookup are pure map operations
	const grantID = "11111111-1111-1111-1111-111111111111"
	const token = "some-plaintext-token"

	c.Remove(grantID) // NOTIFY beat the first load that would have contained this grant

	c.apply([]grantRow{{
		ID:             grantID,
		Subject:        "agent-a",
		CommitterEmail: "agent@example.com",
		TokenHash:      hashToken(token),
		Scopes:         []string{"git.sign:github.com/abradner/chuvar"},
	}})

	if _, ok := c.Lookup(token); ok {
		t.Fatal("apply introduced a grant that was revoked before the cache ever held it")
	}
}

// TestCache_TombstonesPrunedAfterTTL pins the memory bound apply claims:
// tombstones exist only to cover the snapshot-to-swap window (seconds), and
// entries older than tombstoneTTL are dropped on the next apply rather than
// accumulating for the process's lifetime.
func TestCache_TombstonesPrunedAfterTTL(t *testing.T) {
	c := NewCache(nil)
	c.Remove("11111111-1111-1111-1111-111111111111")

	c.mu.Lock()
	c.tombstones["11111111-1111-1111-1111-111111111111"] = time.Now().Add(-tombstoneTTL - time.Minute)
	c.mu.Unlock()

	c.apply(nil)

	c.mu.Lock()
	n := len(c.tombstones)
	c.mu.Unlock()
	if n != 0 {
		t.Fatalf("tombstones after applying past the TTL = %d entries, want 0 (pruned)", n)
	}
}

// TestCache_Watch_RevocationPropagatesViaNotify is the end-to-end proof of
// the design decision Watch's own doc comment justifies: revoking a grant
// through an ordinary SQL UPDATE (standing in for whatever future path
// actually performs a revocation — apiserver's today) reaches a running
// Cache.Watch loop via LISTEN/NOTIFY, with no explicit Load call from the
// test at all.
func TestCache_Watch_RevocationPropagatesViaNotify(t *testing.T) {
	pool := testPool(t)
	fx := insertCapabilityGrant(t, pool, "agent-a", "agent@example.com", []string{"git.sign:github.com/abradner/chuvar"}, nil)

	c := NewCache(pool)
	if err := c.Load(context.Background()); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if _, ok := c.Lookup(fx.Token); !ok {
		t.Fatal("Lookup before revocation: ok = false, want true")
	}

	watch(t, c)

	// A notification sent before the watch loop listens is lost.
	waitForListener(t, pool)

	revokeGrant(t, pool, fx.GrantID)

	eventually(t, "the revocation to reach the cache via LISTEN/NOTIFY", func() bool {
		return evictedByNotify(c, fx.GrantID)
	})
	if _, ok := c.Lookup(fx.Token); ok {
		t.Fatal("Lookup after the notification: ok = true, want false")
	}
}

// evictedByNotify tells a notification from a reload, which also drops a revoked
// grant but leaves no tombstone.
func evictedByNotify(c *Cache, grantID string) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	_, ok := c.tombstones[grantID]
	return ok
}

// watch runs c.Watch until the test ends or stop is called. Its reconcile
// interval is so long that the poll fallback plays no part.
func watch(t *testing.T, c *Cache) (stop context.CancelFunc, returned <-chan struct{}) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.Watch(ctx, time.Hour)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return cancel, done
}

// The watch keeps its connection for as long as brokerd runs, so it must not be
// one of the pool's: signing needs those, to write its audit entry.
func TestCache_Watch_LeavesThePoolItsConnections(t *testing.T) {
	pool := testPool(t)
	cfg := pool.Config()
	cfg.MaxConns = 1
	only, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("a pool of one connection: %v", err)
	}
	t.Cleanup(only.Close)

	watch(t, NewCache(only))
	waitForListener(t, pool)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := only.Exec(ctx, `SELECT 1`); err != nil {
		t.Fatalf("the pool has no connection left while the cache listens: %v", err)
	}
}

// Nobody is told of a revocation between the load at start and the LISTEN.
func TestCache_Watch_CatchesARevocationFromBeforeItListened(t *testing.T) {
	pool := testPool(t)
	fx := insertCapabilityGrant(t, pool, "agent-a", "agent@example.com", []string{"git.sign:github.com/abradner/chuvar"}, nil)
	c := NewCache(pool)
	if err := c.Load(context.Background()); err != nil {
		t.Fatalf("Load: %v", err)
	}
	revokeGrant(t, pool, fx.GrantID)

	watch(t, c)

	eventually(t, "the cache to drop a grant that was revoked before it listened", func() bool {
		_, ok := c.Lookup(fx.Token)
		return !ok
	})
}

func TestCache_Watch_ReconnectsAndReloads(t *testing.T) {
	pool := testPool(t)
	scopes := []string{"git.sign:github.com/abradner/chuvar"}
	during := insertCapabilityGrant(t, pool, "agent-a", "agent@example.com", scopes, nil)
	after := insertCapabilityGrant(t, pool, "agent-b", "agent@example.com", scopes, nil)
	c := NewCache(pool)
	if err := c.Load(context.Background()); err != nil {
		t.Fatalf("Load: %v", err)
	}
	watch(t, c)
	first := waitForListener(t, pool)

	// Revoked while nobody listens, so only a reload can tell.
	endBackend(t, pool, first)
	revokeGrant(t, pool, during.GrantID)
	eventually(t, "the cache to drop a grant that was revoked while it was not listening", func() bool {
		_, ok := c.Lookup(during.Token)
		return !ok
	})

	if second := waitForListener(t, pool); second == first {
		t.Fatalf("the connection that was ended (%d) still listens", first)
	}
	revokeGrant(t, pool, after.GrantID)
	eventually(t, "a revocation to arrive over the new connection", func() bool {
		return evictedByNotify(c, after.GrantID)
	})
}

// holdUpLoads makes every load wait inside Postgres until release is called or
// the test ends. Revoking a grant goes on working.
func holdUpLoads(t *testing.T, pool *pgxpool.Pool) (release func()) {
	t.Helper()
	tx, err := pool.Begin(context.Background())
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	release = sync.OnceFunc(func() { tx.Rollback(context.Background()) }) //nolint:errcheck // it only held a lock
	t.Cleanup(release)
	if _, err := tx.Exec(context.Background(), `LOCK TABLE capability_grant_tokens IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatalf("locking the table: %v", err)
	}
	return release
}

// loadsHeldUp counts the loads that wait because of holdUpLoads.
func loadsHeldUp(t *testing.T, pool *pgxpool.Pool) (n int) {
	t.Helper()
	if err := pool.QueryRow(context.Background(), `SELECT count(*) FROM pg_stat_activity
		WHERE datname = current_database() AND wait_event_type = 'Lock' AND query LIKE '%JOIN capability_grant_tokens%'`).Scan(&n); err != nil {
		t.Fatalf("looking for waiting loads: %v", err)
	}
	return n
}

// A load that hangs holds up neither a notification nor a new connection.
func TestCache_Watch_ListensWhileALoadHangs(t *testing.T) {
	pool := testPool(t)
	scopes := []string{"git.sign:github.com/abradner/chuvar"}
	one := insertCapabilityGrant(t, pool, "agent-a", "agent@example.com", scopes, nil)
	two := insertCapabilityGrant(t, pool, "agent-b", "agent@example.com", scopes, nil)
	c := NewCache(pool)
	if err := c.Load(context.Background()); err != nil {
		t.Fatalf("Load: %v", err)
	}
	c.loadTimeout = time.Hour
	holdUpLoads(t, pool)
	watch(t, c)
	first := waitForListener(t, pool)
	eventually(t, "the load that follows the LISTEN to hang", func() bool { return loadsHeldUp(t, pool) > 0 })

	revokeGrant(t, pool, one.GrantID)
	eventually(t, "a revocation to arrive while a load hangs", func() bool { return evictedByNotify(c, one.GrantID) })

	endBackend(t, pool, first)
	waitForListener(t, pool)
	revokeGrant(t, pool, two.GrantID)
	eventually(t, "a revocation to arrive over a new connection while a load hangs", func() bool { return evictedByNotify(c, two.GrantID) })
	for _, fx := range []grantFixture{one, two} {
		if _, ok := c.Lookup(fx.Token); ok {
			t.Errorf("Lookup(revoked grant %s): ok = true, want false", fx.GrantID)
		}
	}
}

// endBackend ends a connection from Postgres's side and waits until it is gone.
func endBackend(t *testing.T, pool *pgxpool.Pool, pid int32) {
	t.Helper()
	var ended bool
	if err := pool.QueryRow(context.Background(), `SELECT pg_terminate_backend($1, 10000)`, pid).Scan(&ended); err != nil || !ended {
		t.Fatalf("ending the connection of backend %d: ended = %v, %v", pid, ended, err)
	}
}

// A revocation from before the LISTEN is known only to a load, so one that fails
// must not wait for the next periodic one, which is an hour away here.
func TestCache_Watch_RepeatsAFailedLoadSoon(t *testing.T) {
	pool := testPool(t)
	fx := insertCapabilityGrant(t, pool, "agent-a", "agent@example.com", []string{"git.sign:github.com/abradner/chuvar"}, nil)
	c := NewCache(pool)
	if err := c.Load(context.Background()); err != nil {
		t.Fatalf("Load: %v", err)
	}
	revokeGrant(t, pool, fx.GrantID)
	c.loadTimeout = 500 * time.Millisecond
	release := holdUpLoads(t, pool)
	watch(t, c)
	eventually(t, "a load to hang", func() bool { return loadsHeldUp(t, pool) > 0 })
	eventually(t, "that load to give up", func() bool { return loadsHeldUp(t, pool) == 0 })

	release()
	eventually(t, "a later load to drop the revoked grant", func() bool {
		_, ok := c.Lookup(fx.Token)
		return !ok
	})
}

// deafConn is a connection whose other end is gone without a word, once deaf is
// set: nothing that is sent arrives, so nothing comes back either.
type deafConn struct {
	net.Conn
	deaf     atomic.Bool
	lost     atomic.Bool     // something was sent while deaf
	onListen func(*deafConn) // called before a LISTEN is sent
	onClose  func(*deafConn) // called before the connection is closed
}

func (c *deafConn) Write(b []byte) (int, error) {
	if c.onListen != nil && bytes.Contains(b, []byte("LISTEN")) {
		c.onListen(c)
	}
	if c.deaf.Load() {
		c.lost.Store(true)
		return len(b), nil
	}
	return c.Conn.Write(b)
}

func (c *deafConn) Close() error {
	if c.onClose != nil {
		c.onClose(c)
	}
	return c.Conn.Close()
}

// A connection can die without either end noticing, and then whoever uses it
// waits. None of these keeps the cache from listening again: such a one in the
// pool, a new one that is dead from the start, one that dies at the LISTEN and
// then can't be closed either.
func TestCache_Watch_ListensAgainWhenConnectionsAreDead(t *testing.T) {
	pool := testPool(t)
	scopes := []string{"git.sign:github.com/abradner/chuvar"}
	during := insertCapabilityGrant(t, pool, "agent-a", "agent@example.com", scopes, nil)
	after := insertCapabilityGrant(t, pool, "agent-b", "agent@example.com", scopes, nil)

	var mu sync.Mutex
	var connected []*deafConn
	var nextIsDead, dieAtListen atomic.Bool
	letItClose := make(chan struct{})
	cfg := pool.Config()
	dial := cfg.ConnConfig.DialFunc
	cfg.ConnConfig.DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
		raw, err := dial(ctx, network, addr)
		if err != nil || !nextIsDead.CompareAndSwap(true, false) {
			return raw, err
		}
		dead := &deafConn{Conn: raw}
		dead.deaf.Store(true)
		return dead, nil
	}
	// Not in DialFunc: with TLS that one sees only what is encrypted already.
	cfg.ConnConfig.AfterNetConnect = func(_ context.Context, _ *pgconn.Config, raw net.Conn) (net.Conn, error) {
		var stuck atomic.Bool
		conn := &deafConn{Conn: raw}
		conn.onListen = func(c *deafConn) {
			if dieAtListen.CompareAndSwap(true, false) {
				c.deaf.Store(true)
				stuck.Store(true)
			}
		}
		conn.onClose = func(*deafConn) {
			if stuck.Load() {
				<-letItClose
			}
		}
		mu.Lock()
		defer mu.Unlock()
		connected = append(connected, conn)
		return conn, nil
	}
	dying, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("a pool whose connections can die: %v", err)
	}
	t.Cleanup(dying.Close)
	t.Cleanup(func() { // or closing the pool waits long for the dead ones
		mu.Lock()
		defer mu.Unlock()
		for _, conn := range connected {
			conn.Conn.Close() //nolint:errcheck
		}
	})

	c := NewCache(dying)
	if err := c.Load(context.Background()); err != nil {
		t.Fatalf("Load: %v", err)
	}
	c.loadTimeout, c.listenTimeout, c.listenCloseTimeout = time.Second, time.Second, time.Second
	watch(t, c)
	t.Cleanup(func() { close(letItClose) }) // before the one that waits for Watch
	first := waitForListener(t, pool)
	eventually(t, "an idle connection in the pool", func() bool {
		st := dying.Stat()
		return st.IdleConns() > 0 && st.AcquiredConns() == 0
	})

	mu.Lock()
	for _, conn := range connected {
		conn.deaf.Store(true)
	}
	mu.Unlock()
	nextIsDead.Store(true)
	dieAtListen.Store(true)
	endBackend(t, pool, first)
	revokeGrant(t, pool, during.GrantID)

	waitForListener(t, pool)
	if nextIsDead.Load() || dieAtListen.Load() {
		t.Fatal("the cache listens again without having met both kinds of dead connection")
	}
	revokeGrant(t, pool, after.GrantID)
	eventually(t, "a revocation to arrive over the new connection", func() bool { return evictedByNotify(c, after.GrantID) })
	eventually(t, "a reload to drop what was revoked meanwhile", func() bool {
		_, ok := c.Lookup(during.Token)
		return !ok
	})
}

// Postgres can refuse a new connection, when it has too many, while those in the
// pool go on working. Then only a reload tells of a revocation, and the next
// periodic one is an hour away here.
func TestCache_Watch_ReloadsWhileItCannotListen(t *testing.T) {
	pool := testPool(t)
	fx := insertCapabilityGrant(t, pool, "agent-a", "agent@example.com", []string{"git.sign:github.com/abradner/chuvar"}, nil)
	var refused atomic.Int32
	var refusing atomic.Bool
	cfg := pool.Config()
	dial := cfg.ConnConfig.DialFunc
	cfg.ConnConfig.DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if refusing.Load() {
			refused.Add(1)
			return nil, errors.New("refused by the test")
		}
		return dial(ctx, network, addr)
	}
	full, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("a pool that gets no new connection: %v", err)
	}
	t.Cleanup(full.Close)
	c := NewCache(full)
	watch(t, c)
	eventually(t, "the load that follows the LISTEN", func() bool {
		_, ok := c.Lookup(fx.Token)
		return ok
	})

	refusing.Store(true)
	endBackend(t, pool, waitForListener(t, pool))
	eventually(t, "a failed attempt to listen", func() bool { return refused.Load() > 0 })
	revokeGrant(t, pool, fx.GrantID)
	eventually(t, "a reload to drop the revoked grant", func() bool {
		_, ok := c.Lookup(fx.Token)
		return !ok
	})
	if evictedByNotify(c, fx.GrantID) {
		t.Fatal("a notification arrived, so this shows nothing about reloads")
	}
}

// When Watch is stopped while Postgres has yet to answer the LISTEN, pgx closes
// that connection in the background, after another one to cancel the command. That
// other one is slow here, so Watch returns too early if it does not wait.
func TestCache_Watch_WaitsForAConnectionThatWasCutOff(t *testing.T) {
	pool := testPool(t)
	asked, closed := make(chan *deafConn, 1), make(chan struct{})
	closeOnce := sync.OnceFunc(func() { close(closed) })
	var listens atomic.Int32
	var stopping atomic.Bool
	cfg := pool.Config()
	dial := cfg.ConnConfig.DialFunc
	cfg.ConnConfig.DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if stopping.Load() {
			time.Sleep(200 * time.Millisecond)
		}
		return dial(ctx, network, addr)
	}
	cfg.ConnConfig.AfterNetConnect = func(_ context.Context, _ *pgconn.Config, raw net.Conn) (net.Conn, error) {
		return &deafConn{Conn: raw, onListen: func(c *deafConn) {
			if listens.Add(1) > 1 {
				return // the test fails below
			}
			c.deaf.Store(true)
			c.onClose = func(*deafConn) { closeOnce() }
			asked <- c
		}}, nil
	}
	slow, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("a pool whose connections get no answer: %v", err)
	}
	t.Cleanup(slow.Close)

	c := NewCache(slow)
	c.listenCloseTimeout = time.Minute
	c.listenTimeout = time.Hour // only stop may cut it off, however slow the machine is
	stop, returned := watch(t, c)
	unanswered := <-asked
	eventually(t, "the LISTEN to get lost", func() bool { return unanswered.lost.Load() })
	unanswered.deaf.Store(false) // only the LISTEN: Postgres has to hear the goodbye
	stopping.Store(true)
	stop()
	<-returned
	select {
	case <-closed:
	default:
		t.Fatal("Watch returned before its connection was closed")
	}
	if n := listens.Load(); n != 1 {
		t.Fatalf("%d connections sent a LISTEN, want 1: the one closed may not be the one that stop cut off", n)
	}
}

// A load that runs out of time changes nothing: it neither brings back a grant
// that was revoked meanwhile nor drops one that is still good. The tombstone is
// taken away here so that it can't be what keeps the revoked grant out.
func TestCache_Load_ThatTimesOutChangesNothing(t *testing.T) {
	pool := testPool(t)
	scopes := []string{"git.sign:github.com/abradner/chuvar"}
	revoked := insertCapabilityGrant(t, pool, "agent-a", "agent@example.com", scopes, nil)
	good := insertCapabilityGrant(t, pool, "agent-b", "agent@example.com", scopes, nil)
	c := NewCache(pool)
	if err := c.Load(context.Background()); err != nil {
		t.Fatalf("Load: %v", err)
	}
	c.loadTimeout = 500 * time.Millisecond
	release := holdUpLoads(t, pool)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- c.Load(ctx) }()
	eventually(t, "the load to hang", func() bool { return loadsHeldUp(t, pool) > 0 })
	c.Remove(revoked.GrantID)
	c.mu.Lock()
	clear(c.tombstones)
	c.mu.Unlock()
	if err := <-result; !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Load = %v, want a timeout", err)
	}
	if ctx.Err() != nil {
		t.Fatal("Load ended only when its caller's time was up")
	}
	release()

	if _, ok := c.Lookup(revoked.Token); ok {
		t.Error("the load that timed out brought a revoked grant back")
	}
	if _, ok := c.Lookup(good.Token); !ok {
		t.Error("the load that timed out dropped a good grant")
	}
}

// A load may work from a snapshot a little older than loadTimeout, and only the
// tombstones tell it what was revoked since.
func TestCache_TombstonesOutliveALoad(t *testing.T) {
	if c := NewCache(nil); c.loadTimeout <= 0 || 2*c.loadTimeout > tombstoneTTL {
		t.Fatalf("a load may take %v and a tombstone lasts %v; want at least twice as long", c.loadTimeout, tombstoneTTL)
	}
}

// When Watch returns, nothing of it may still be running: brokerd closes the pool
// and ends. Holding mu keeps the listening half busy with a notification for as
// long as the test likes.
func TestCache_Watch_EndsItsConnectionBeforeItReturns(t *testing.T) {
	pool := testPool(t)
	fx := insertCapabilityGrant(t, pool, "agent-a", "agent@example.com", []string{"git.sign:github.com/abradner/chuvar"}, nil)
	c := NewCache(pool)
	stop, returned := watch(t, c)
	eventually(t, "the load that follows the LISTEN", func() bool {
		_, ok := c.Lookup(fx.Token)
		return ok
	})

	c.mu.RLock()
	revokeGrant(t, pool, fx.GrantID)
	eventually(t, "the listening half to wait for mu", func() bool {
		if c.mu.TryRLock() { // fails once somebody waits to write
			c.mu.RUnlock()
			return false
		}
		return true
	})
	stop()
	select {
	case <-returned:
		t.Error("Watch returned while its listening half was still running")
	case <-time.After(200 * time.Millisecond):
	}
	c.mu.RUnlock()

	<-returned
	eventually(t, "the listening connection to end", func() bool {
		var n int
		if err := pool.QueryRow(context.Background(), `SELECT count(*) FROM pg_stat_activity
			WHERE datname = current_database() AND query = 'LISTEN chuvar_grant_revoked'`).Scan(&n); err != nil {
			t.Fatalf("looking for the listening connection: %v", err)
		}
		return n == 0
	})
}

// waitForListener returns the process id of the Postgres backend that listens
// for revocations, once there is one. An idle backend shows its last command, so
// by then the LISTEN has taken effect.
func waitForListener(t *testing.T, pool *pgxpool.Pool) int32 {
	t.Helper()
	var pid int32
	eventually(t, "a connection to LISTEN for revocations", func() bool {
		err := pool.QueryRow(context.Background(), `SELECT pid FROM pg_stat_activity
			WHERE datname = current_database() AND state = 'idle' AND query = 'LISTEN chuvar_grant_revoked'`).Scan(&pid)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			t.Fatalf("looking for the listening connection: %v", err)
		}
		return err == nil
	})
	return pid
}

// eventually waits for ok. Its limit only ends a test that has failed, so it is
// far longer than a loaded machine needs.
func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(30 * time.Second); !ok(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("waited 30s for %s", what)
		}
	}
}
