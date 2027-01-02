package broker

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/abradner/chuvar/backend/internal/db"
	"github.com/abradner/chuvar/backend/internal/scope"
)

// hashToken derives the lookup key for a plaintext bearer token, the same
// way store.HashToken does for reviewer tokens (crypto/sha256 — this value
// is compared against untrusted socket input on every request, so it must
// resist adversarial construction, not just accidental collision). Not
// reused from internal/store directly: this package deliberately holds no
// dependency on that package at all (see store.go's doc comment) — three
// lines of sha256 is a smaller cost than the dependency it would avoid.
func hashToken(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

// Entry is one authorized capability grant, as held in the live cache.
type Entry struct {
	GrantID        string
	Subject        string
	CommitterEmail string
	Scopes         []scope.Scope
	ExpiresAt      *time.Time
}

// expired reports whether e's grant has passed its expiry, checked against
// wall-clock time at the moment of the call — not against cache freshness.
// This is what lets expiry be enforced correctly even between cache
// refreshes: a stale-but-not-yet-refreshed cache entry for an expired grant
// still answers NO_GRANT correctly, because every Lookup re-checks this
// rather than trusting the cache's mere presence of the entry.
func (e Entry) expired() bool {
	return e.ExpiresAt != nil && !time.Now().Before(*e.ExpiresAt)
}

// Cache is brokerd's in-memory index of active capability grants, keyed by
// hashed socket-auth token. Built once from the database at boot and kept
// current by a combination of a push (LISTEN/NOTIFY on revocation, see
// Watch) and a periodic pull (a full reload, the fallback for a missed or
// dropped notification) — see Watch's doc comment for the full reasoning.
//
// This is what makes the 2026-08-09 "the sign call consults only in-process
// state" decision true for the *authorization* question: Lookup never
// touches the database. Sign's own audit write is the one part of a sign
// call that still does (see broker.go).
type Cache struct {
	pool *pgxpool.Pool

	// loadMu serializes Load end to end (query included), so two concurrent
	// reloads can never apply their snapshots out of order — without it, an
	// older query's snapshot could land after a newer one's and briefly
	// reintroduce whatever the newer one had already dropped. Once brokerd
	// serves, only Watch's own loop loads, one at a time.
	loadMu sync.Mutex
	// These are the constants of the same names, except in tests.
	loadTimeout, listenTimeout, listenCloseTimeout time.Duration

	mu      sync.RWMutex
	byToken map[string]Entry  // key: hashToken(plaintext), as a string for map-key use
	tokenOf map[string]string // grantID -> byToken key, so Remove(grantID) doesn't need the plaintext token

	// tombstones records grants evicted by Remove, so a reload whose
	// database snapshot was taken *before* a revocation committed cannot
	// resurrect the revoked grant when its map swap lands *after* the
	// NOTIFY-triggered Remove already evicted it (Load runs concurrently
	// with watchNotify's Remove by design; without this, that interleaving
	// silently reinstates a revoked grant's signing token until the next
	// reload — exactly the window success criterion 4 says must not exist).
	// Safe because a revocation is permanent (revoked_at is set, never
	// cleared, anywhere in this codebase — history is append-only), so
	// suppressing a tombstoned grant id can never suppress a legitimately
	// active grant. Entries are pruned after tombstoneTTL purely to bound
	// memory; see apply.
	tombstones map[string]time.Time
}

// tombstoneTTL bounds how long a Remove'd grant id keeps suppressing
// reloads. It has to outlive the gap between a reload's database snapshot and
// its map swap: loadTimeout at most for the query, then a moment to build the
// maps and take the lock. Minutes is comfortably past that while keeping the
// tombstone map bounded by "revocations in the last few minutes," which at
// human revocation rates is a handful of entries.
const tombstoneTTL = 5 * time.Minute

// loadTimeout bounds the query of one load, with the wait for a connection. If it
// takes longer, the load fails and changes nothing. What follows a query that
// succeeded is not bounded: see tombstoneTTL, which has to stay well above this.
const loadTimeout = 10 * time.Second

// NewCache returns an empty Cache. Callers must call Load before serving any
// request — an empty-but-never-loaded cache and an empty-because-no-grants-
// exist cache are indistinguishable by design (both correctly answer
// NO_GRANT to everything), so there is no separate "not ready" state to
// plumb through the socket protocol; an operator relying on this should
// confirm via logs that the initial Load succeeded, which cmd/brokerd's
// boot sequence treats as fatal if it doesn't (fail closed, not "start
// serving NO_GRANT to everyone and hope someone notices").
func NewCache(pool *pgxpool.Pool) *Cache {
	return &Cache{
		pool:               pool,
		loadTimeout:        loadTimeout,
		listenTimeout:      listenTimeout,
		listenCloseTimeout: listenCloseTimeout,
		byToken:            make(map[string]Entry),
		tokenOf:            make(map[string]string),
		tombstones:         make(map[string]time.Time),
	}
}

// Load replaces the cache's contents wholesale with the current set of
// active capability grants read from the database. If the query fails, or takes
// longer than loadTimeout, the contents stay as they were. Safe to call
// concurrently with Lookup and Remove — see apply for how the swap
// interacts with a Remove that raced the query, and the loadMu field for
// how concurrent Loads are ordered.
func (c *Cache) Load(ctx context.Context) error {
	c.loadMu.Lock()
	defer c.loadMu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, c.loadTimeout)
	defer cancel()
	rows, err := loadCapabilityGrants(ctx, c.pool)
	if err != nil {
		return fmt.Errorf("broker: cache load: %w", err)
	}
	c.apply(rows)
	return nil
}

// apply builds and swaps in the cache maps from a query snapshot. The swap
// is atomic under the write lock, so a concurrent Lookup sees either the old
// or the new snapshot, never a partially-rebuilt one.
//
// The tombstone pass is the ordering guard between a reload and a
// concurrent Remove (see the tombstones field's doc comment for the exact
// interleaving it closes): rows is a database snapshot that may predate a
// revocation the NOTIFY path has already acted on, so any grant Remove has
// evicted is deleted from the snapshot before it goes live. Remove and
// apply both run under c.mu, so a Remove lands either before the swap (its
// tombstone filters the snapshot here) or after it (it deletes from the
// newly-swapped maps directly) — there is no third interleaving.
func (c *Cache) apply(rows []grantRow) {
	byToken := make(map[string]Entry, len(rows))
	tokenOf := make(map[string]string, len(rows))
	for _, r := range rows {
		scopes, err := parseScopes(r.Scopes)
		if err != nil {
			// A grant with an unparseable stored scope, OR a syntactically
			// well-formed but untargeted capability scope, is an
			// operator/data problem — not a reason to fail the whole cache
			// load — every other grant should still work. Logged loudly,
			// skipped individually: this is the "fail closed, loudly" half
			// of the 2026-08-09 require-target decision (docs/
			// capability-broker.md) applied at the one place brokerd reads
			// a capability grant's scopes back — grant-creation validation
			// (scope.ValidateCapability, store-side) is meant to keep an
			// untargeted capability scope from ever being persisted, but
			// this package holds no dependency on internal/store (see
			// store.go's doc comment) and cannot assume every row in
			// grant_scopes went through that gate — a fixture, an
			// operator's psql, or a future bulk-import path could still
			// write one directly. A grant that can structurally never cover
			// any request this broker would accept (checkScope requires a
			// targeted request too) is refused here rather than cached as
			// dead weight: the resulting effect is a Cache.Lookup miss for
			// that grant's token, i.e. NO_GRANT, not SCOPE_DENIED — from a
			// caller's perspective indistinguishable from a token that was
			// never granted anything, which is the point.
			slog.Error("broker: cache load: skipping grant with invalid or untargeted stored scope",
				"grant_id", r.ID, "error", err)
			continue
		}
		key := string(r.TokenHash)
		byToken[key] = Entry{
			GrantID:        r.ID,
			Subject:        r.Subject,
			CommitterEmail: r.CommitterEmail,
			Scopes:         scopes,
			ExpiresAt:      r.ExpiresAt,
		}
		tokenOf[r.ID] = key
	}

	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	for id, at := range c.tombstones {
		if now.Sub(at) > tombstoneTTL {
			delete(c.tombstones, id)
			continue
		}
		if key, ok := tokenOf[id]; ok {
			delete(byToken, key)
			delete(tokenOf, id)
		}
	}
	c.byToken = byToken
	c.tokenOf = tokenOf
}

// parseScopes validates every stored scope string on a capability grant row
// with scope.ValidateCapability, not the weaker scope.Validate that memory
// scopes use — every row loadCapabilityGrants returns is already filtered to
// kind = 'capability' (see its query), so every scope on it must carry a
// target (2026-08-09 require-target decision) or the whole grant is refused
// (see apply's caller, which skips-and-logs rather than caching a grant that
// can never match any request checkScope will accept).
func parseScopes(raw []string) ([]scope.Scope, error) {
	out := make([]scope.Scope, len(raw))
	for i, s := range raw {
		sc := scope.Scope(s)
		if err := scope.ValidateCapability(sc); err != nil {
			return nil, err
		}
		out[i] = sc
	}
	return out, nil
}

// Lookup finds the active grant authorized by plaintext, if any. The second
// return value is false both when no grant matches the token at all and
// when a matching grant has since expired — deliberately indistinguishable
// to the caller (see Entry.expired's doc comment on why expiry is
// re-checked here rather than trusted from cache freshness), matching
// AuthenticateReviewerToken's stance in internal/store: "no such active
// token" and "revoked/expired token" collapse to the same false, so a
// caller can't use response shape to probe which tokens exist versus are
// merely expired.
func (c *Cache) Lookup(plaintext string) (Entry, bool) {
	// A Go map lookup, not a byte-by-byte comparison against attacker-
	// controlled input — same reasoning as AuthenticateReviewerToken's own
	// doc comment: this is an exact-match hash-table lookup keyed by a full
	// SHA-256 hash, whose timing is a function of hash-table bucket depth,
	// not of how many leading bytes of the presented token happened to
	// match some stored value. No subtle.ConstantTimeCompare needed here
	// for the same reason none is needed there.
	key := string(hashToken(plaintext))
	c.mu.RLock()
	e, ok := c.byToken[key]
	c.mu.RUnlock()
	if !ok || e.expired() {
		return Entry{}, false
	}
	return e, true
}

// Remove drops grantID from the cache immediately, with no database round
// trip — this is what makes revocation propagate at in-process speed (the
// "revoking stops signing within seconds" success criterion) even under
// Watch's push path, and what keeps the push path from needing to touch the
// database at all: the revocation trigger's NOTIFY payload is the grant id,
// nothing more is needed to answer "is this grant still good."
func (c *Cache) Remove(grantID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	// Tombstone unconditionally — even when the grant isn't currently in the
	// maps. An in-flight reload's snapshot can contain a grant this cache
	// has never held (loaded-then-revoked before this process's first sight
	// of it, mid-query), and the tombstone is what keeps that snapshot from
	// introducing it. See the tombstones field's doc comment.
	c.tombstones[grantID] = time.Now()
	if key, ok := c.tokenOf[grantID]; ok {
		delete(c.byToken, key)
		delete(c.tokenOf, grantID)
	}
}

// Watch runs until ctx is cancelled, keeping the cache current via two
// independent mechanisms — chosen and justified here rather than only in
// the commit message, since this is the load-bearing design decision
// issue #95 left open ("pick LISTEN/NOTIFY or the existing SSE stream"):
//
//  1. LISTEN on the chuvar_grant_revoked channel (see the
//     20260809140000_capability_grant_signing migration's trigger): a
//     revocation notifies with the grant id as payload, and this loop
//     calls Cache.Remove directly — no query, so a revocation reaches the
//     cache even if, at that exact moment, the rest of the database is
//     under load. LISTEN/NOTIFY was chosen over reusing the existing SSE
//     stream (internal/api/events.go) because that stream is an
//     apiserver-owned HTTP surface built for the browser approval UI —
//     coupling brokerd to it would mean brokerd depending on apiserver
//     being up (a second process, a second failure mode) purely to learn
//     about a database change both processes can already see directly.
//     LISTEN/NOTIFY is native to the one thing brokerd already depends on
//     (Postgres), needs no new schema surface beyond the trigger, and
//     needs no HTTP client, timeout, or retry policy of its own.
//  2. A periodic full Load, independent of (1). LISTEN connections can
//     drop (network blip, a restart of Postgres) without an application-visible
//     error until the next attempted read — a dropped LISTEN silently
//     stops delivering notifications rather than failing loudly. The
//     periodic reload is the fallback that bounds how long that gap can
//     last, and it is also what picks up newly-provisioned grants (no
//     capability-grant creation surface exists yet — issue #96 — so this
//     matters more for future-proofing than for anything reachable today).
//
// A dropped LISTEN connection is replaced after listenReconnectDelay. Each time
// it has begun to listen, the first time included, Watch reloads at once: that
// is how it learns what was revoked while it was not listening. While it cannot
// listen, it reloads before each new attempt. A reload that fails is repeated
// after reloadRetryDelay. None of these waits out the rest of the current
// reconcile interval. Listening never waits for a reload, nor for a connection of
// the pool, so a reload that hangs holds up neither notifications nor a new
// connection.
//
// The LISTEN connection is Watch's own (see listenOnce). Watch waits for it to end
// before it returns, but no longer than listenCloseTimeout.
func (c *Cache) Watch(ctx context.Context, reconcileInterval time.Duration) {
	reload := make(chan struct{}, 1)
	var wg sync.WaitGroup
	wg.Go(func() { c.watchNotify(ctx, reload) })
	defer wg.Wait()

	ticker := time.NewTicker(reconcileInterval)
	defer ticker.Stop()
	var retry <-chan time.Time // set after a reload that failed
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-reload:
		case <-retry:
		}
		retry = nil
		if err := c.Load(ctx); err != nil && ctx.Err() == nil {
			slog.Error("broker: cache reload failed, trying again", "error", err, "retry_in", reloadRetryDelay)
			retry = time.After(reloadRetryDelay)
		}
	}
}

// reloadRetryDelay is how soon Watch repeats a reload that failed. Until one
// succeeds, a revocation that no notification told it of is still unknown.
const reloadRetryDelay = 2 * time.Second

// listenReconnectDelay bounds how fast watchNotify retries a dropped LISTEN
// connection — fast enough that a transient blip barely matters, slow
// enough not to hammer a database that's down for a real reason.
const listenReconnectDelay = 2 * time.Second

// requestReload wakes Watch's loop. If an earlier request is still waiting there,
// its reload covers this one too.
func requestReload(reload chan<- struct{}) {
	select {
	case reload <- struct{}{}:
	default:
	}
}

// watchNotify keeps a connection listening until ctx is cancelled. It never loads
// by itself, since it would not hear anything meanwhile.
func (c *Cache) watchNotify(ctx context.Context, reload chan<- struct{}) {
	for {
		if ctx.Err() != nil {
			return
		}
		if err := c.listenOnce(ctx, reload); err != nil && ctx.Err() == nil {
			slog.Warn("broker: revocation-watch LISTEN connection failed, reconnecting",
				"error", err, "retry_in", listenReconnectDelay)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(listenReconnectDelay):
		}
		// The next attempt may fail too, and until one succeeds only a reload
		// tells of a revocation.
		requestReload(reload)
	}
}

// listenTimeout bounds one attempt to begin listening: to connect, and to have
// Postgres confirm the LISTEN.
const listenTimeout = 10 * time.Second

// listenCloseTimeout bounds how long listenOnce waits for its connection to end:
// before the next attempt to listen, and before Watch returns.
const listenCloseTimeout = 2 * time.Second

// listenOnce listens on a connection that it opens itself, with the pool's
// settings. One from the pool would be missing there for as long as this listens,
// and signing writes its audit entry through the pool. It could also be one that
// died unnoticed, or a full pool could make this wait. It requests a reload once
// Postgres will notify it.
func (c *Cache) listenOnce(ctx context.Context, reload chan<- struct{}) error {
	setupCtx, cancel := context.WithTimeout(ctx, c.listenTimeout)
	defer cancel()
	conn, err := db.ConnectLike(setupCtx, c.pool)
	if err != nil {
		return fmt.Errorf("broker: connecting to LISTEN: %w", err)
	}
	defer func() {
		// ctx has usually been cancelled by now.
		closeCtx, cancel := context.WithTimeout(context.Background(), c.listenCloseTimeout)
		defer cancel()
		conn.Close(closeCtx) //nolint:errcheck // there is nothing left to do about it
		// After a command that was cut off, pgx is closing it in the background.
		select {
		case <-conn.PgConn().CleanupDone():
		case <-closeCtx.Done():
		}
	}()

	if _, err := conn.Exec(setupCtx, "LISTEN chuvar_grant_revoked"); err != nil {
		return fmt.Errorf("broker: LISTEN chuvar_grant_revoked: %w", err)
	}
	requestReload(reload)

	for {
		notif, err := conn.WaitForNotification(ctx)
		if err != nil {
			if errors.Is(err, context.Canceled) {
				return nil
			}
			return fmt.Errorf("broker: waiting for notification: %w", err)
		}
		c.Remove(notif.Payload)
	}
}
