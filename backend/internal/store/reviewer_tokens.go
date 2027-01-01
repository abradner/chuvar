package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/hotp"

	"github.com/abradner/chuvar/backend/internal/custody"
	"github.com/abradner/chuvar/backend/internal/store/sqlcgen"
)

// ReviewerToken is the store-facing view of an authenticated reviewer credential.
// The plaintext token itself is never stored or returned after creation — see
// CreateReviewerToken.
type ReviewerToken struct {
	ID         string
	Label      string
	CreatedAt  time.Time
	LastUsedAt *time.Time
	RevokedAt  *time.Time
}

// HashToken derives the lookup key for a plaintext bearer token. SHA-256 rather
// than a fast non-cryptographic hash for the same reason embed.Stub switched to
// it (internal/embed's doc comment): this value is compared against untrusted
// input on every request, so it should resist adversarial construction, not just
// accidental collision.
func HashToken(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

// totpBinding ties a sealed TOTP secret to the device it was enrolled for.
// Someone who can write to the database but holds no key must not be able to
// give one device another device's secret.
func totpBinding(tokenID string) custody.Binding {
	return custody.Binding{Table: "reviewer_tokens", Column: "totp_secret_enc", RowID: tokenID}
}

// CreateReviewerToken records a new device/reviewer token identified by label and
// returns its store-side record. The caller already generated the plaintext
// token and is responsible for showing it to the operator exactly once — this
// method only ever persists the hash. totpSecret is the device's enrolled TOTP
// secret (base32, empty if the caller chose not to enroll one) — see
// api.createToken. A token with no secret simply cannot pass requireTOTP later;
// it isn't a distinct error here.
//
// The secret is sealed before it reaches Postgres. Enrolling one therefore
// requires a Store built by NewSealed: without a key the only way to satisfy
// the caller would be to write the secret in the clear, and that is the exact
// failure this column was changed to close.
//
// by is who creates it, and is recorded with it.
func (s *Store) CreateReviewerToken(ctx context.Context, label, plaintext, totpSecret string, by AuthenticatedReviewer) (ReviewerToken, error) {
	if label == "" {
		return ReviewerToken{}, fmt.Errorf("store: reviewer token label must not be empty")
	}
	if by.Label == "" {
		return ReviewerToken{}, fmt.Errorf("store: a reviewer token needs to know who creates it")
	}
	id, err := uuid.NewV7()
	if err != nil {
		return ReviewerToken{}, fmt.Errorf("store: new reviewer token id: %w", err)
	}
	// Insert and (when a factor is actually enrolled) latch in one transaction:
	// the durable ever-enrolled signal must never be able to lag the row that
	// justifies it. If the row committed but the latch did not, a factor reset
	// run before the next enrollment would drop the counts to zero with no latch
	// to keep createToken's gate shut — reopening the exact self-mint hole the
	// latch exists to close (principle 12). A factorless bootstrap token
	// (sealed == nil) deliberately does NOT latch: the whole point of the
	// bootstrap carve-out is that the deployment stays ungated until the
	// operator's first real factor lands.
	tx, err := s.begin(ctx)
	if err != nil {
		return ReviewerToken{}, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck // no-op if already committed
	qtx := s.q.WithTx(tx)

	var sealed []byte
	if totpSecret != "" {
		sl, err := s.sealer(ctx, qtx, DataKeyPurposeSecrets)
		if err != nil {
			return ReviewerToken{}, err
		}
		if sealed, err = sl.key.SealAAD([]byte(totpSecret), totpBinding(id.String())); err != nil {
			return ReviewerToken{}, fmt.Errorf("store: seal totp secret: %w", err)
		}
	}
	row, err := qtx.InsertReviewerToken(ctx, sqlcgen.InsertReviewerTokenParams{
		ID:            id.String(),
		Label:         label,
		TokenHash:     HashToken(plaintext),
		TotpSecretEnc: sealed,
	})
	if err != nil {
		return ReviewerToken{}, fmt.Errorf("store: insert reviewer token: %w", err)
	}
	if sealed != nil {
		if err := qtx.SetEnrollmentLatch(ctx); err != nil {
			return ReviewerToken{}, fmt.Errorf("store: set enrollment latch: %w", err)
		}
	}
	factor := "none"
	if sealed != nil {
		factor = "code"
	}
	if err := logByToken(ctx, qtx, "reviewer_token_created", by, map[string]string{"token_id": row.ID, "label": row.Label, "factor": factor}); err != nil {
		return ReviewerToken{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return ReviewerToken{}, fmt.Errorf("store: commit tx: %w", err)
	}
	return ReviewerToken{ID: row.ID, Label: row.Label, CreatedAt: row.CreatedAt}, nil
}

// AuthenticatedReviewer identifies the token that authenticated a request: Label
// is what every decided_by/approved_by/revoked_by field records, ID is what
// requireTOTP uses to look up that specific device's enrolled secret. Two
// different tokens can share a label (nothing enforces uniqueness there), so
// TOTP verification is always keyed by ID, never by label.
type AuthenticatedReviewer struct {
	ID    string
	Label string
}

// AuthenticateReviewerToken looks up the active (non-revoked) token matching
// plaintext and reports its identity, updating last_used_at as a side effect. The
// second return value is false for "no such active token" — including a revoked
// one — never a distinguishable error, so callers can't use response shape to
// probe which tokens exist versus are merely revoked.
//
// The lookup itself is an exact-match query keyed by a full SHA-256 hash, not a
// byte-by-byte comparison against attacker-controlled input — unlike the shared
// bearer token requireAuth used to compare directly (internal/api's package
// comment), there's no comparable timing side channel here to guard with
// subtle.ConstantTimeCompare: a B-tree equality lookup's timing is a function of
// index depth, not of how many leading bytes of the hash matched.
func (s *Store) AuthenticateReviewerToken(ctx context.Context, plaintext string) (reviewer AuthenticatedReviewer, ok bool, err error) {
	row, err := s.q.LookupActiveReviewerToken(ctx, HashToken(plaintext))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return AuthenticatedReviewer{}, false, nil
		}
		// A real DB failure (connection lost, pool exhausted, a migration
		// that hasn't run) used to be swallowed into the same "not
		// authenticated" result as a merely-unknown token — every request
		// during an outage would come back as an unlogged 401, making the
		// outage itself invisible instead of surfacing as the 500 it
		// actually is. Only "no matching row" means unauthenticated; every
		// other error is a real failure the caller (requireAuth) should log
		// and report as one. Found in review.
		return AuthenticatedReviewer{}, false, fmt.Errorf("store: authenticate reviewer token: %w", err)
	}
	if err := s.q.TouchReviewerToken(ctx, row.ID); err != nil {
		return AuthenticatedReviewer{}, false, fmt.Errorf("store: touch reviewer token: %w", err)
	}
	return AuthenticatedReviewer{ID: row.ID, Label: row.Label}, true, nil
}

// VerifyReviewerTOTP validates a one-time code against the given token's
// enrolled secret. Returns false, not an error, both when no code matches and
// when the token has no secret enrolled — an unenrolled device fails the gate
// the same way a wrong code does, it isn't a distinguishable server error.
//
// A missing sealing key IS an error rather than a false, unlike the cases
// above: those are ordinary "this request doesn't pass" outcomes, whereas a
// keyless Store gating an approval endpoint is a misconfigured deployment. It
// should surface as a 500 the operator investigates, not as a wrong code the
// operator retries.
//
// Each code that is checked is recorded, right or wrong. After a few wrong ones the error is TooManyCodesError until the token has
// waited: see attempts. action is what the code was for.
func (s *Store) VerifyReviewerTOTP(ctx context.Context, by AuthenticatedReviewer, action, code string) (bool, error) {
	at, count, wait, err := s.codes.take(ctx, by.ID)
	if err != nil {
		return false, err
	}
	if count == 0 {
		return false, &TooManyCodesError{Wait: wait}
	}
	step, err := s.codeStep(ctx, by.ID, code)
	if err != nil || step > 0 {
		s.codes.giveBack(by.ID, at)
	}
	if err != nil {
		return false, s.noteRefused(ctx, err, by, action)
	}
	d := factorDetail{Factor: "code", Action: action}
	if step == 0 {
		d.WrongIn24h, d.PausedSeconds = count, int(wait.Seconds())
		return false, s.logFactor(ctx, "second_factor_failed", by, d)
	}
	if err := s.logFactor(ctx, "second_factor_used", by, d); err != nil {
		return false, err
	}
	if c, _ := ctx.Value(codeKey{}).(*CodeInUse); c != nil {
		*c = CodeInUse{by: by, action: action, step: step}
		return true, nil
	}
	err = s.UseNow(ctx, &CodeInUse{by: by, action: action, step: step})
	return err == nil, err
}

// codeStep returns the half-minute step that the code belongs to, or 0 if it is wrong.
func (s *Store) codeStep(ctx context.Context, tokenID, code string) (int64, error) {
	row, err := s.q.GetReviewerTOTPSecret(ctx, tokenID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return 0, nil
		}
		return 0, fmt.Errorf("store: get reviewer totp secret: %w", err)
	}
	if len(row.TotpSecretEnc) == 0 {
		return 0, nil
	}
	if s.keys.Secrets.Key == nil {
		return 0, errors.New("store: cannot verify TOTP without a sealing key " +
			"(build the Store with NewSealed)")
	}
	secret, err := s.keys.Secrets.OpenAAD(row.TotpSecretEnc, totpBinding(tokenID))
	if err != nil {
		// Never a wrong code, so don't report it as one.
		return 0, fmt.Errorf("store: the enrolled totp secret does not open: it was sealed under another "+
			"key, or for another device, or by a version that did not bind secrets to devices (enrol it again): %w", err)
	}
	now := time.Now().Unix() / 30
	for _, step := range []int64{now - 1, now, now + 1} { // as authenticator apps expect: clocks differ
		ok, err := hotp.ValidateCustom(code, uint64(step), string(secret), hotp.ValidateOpts{Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
		if err != nil || !ok {
			continue // also for a code that is no six digits
		}
		if row.LastCodeStep > now+1 {
			return 0, ErrCodeClock
		}
		if step <= row.LastCodeStep {
			return 0, ErrCodeUsed
		}
		return step, nil
	}
	return 0, nil
}

// ListReviewerTokens returns every token, active or revoked, oldest first.
func (s *Store) ListReviewerTokens(ctx context.Context) ([]ReviewerToken, error) {
	rows, err := s.q.ListReviewerTokens(ctx)
	if err != nil {
		return nil, fmt.Errorf("store: list reviewer tokens: %w", err)
	}
	tokens := make([]ReviewerToken, len(rows))
	for i, r := range rows {
		tokens[i] = ReviewerToken{ID: r.ID, Label: r.Label, CreatedAt: r.CreatedAt, LastUsedAt: r.LastUsedAt, RevokedAt: r.RevokedAt}
	}
	return tokens, nil
}

// RevokeReviewerToken marks a token revoked. Errors (rather than silently
// no-opping) on an already-revoked or nonexistent ID, matching RevokeGrant's
// stance in grants.go — the consent/audit path doesn't paper over a bad request.
func (s *Store) RevokeReviewerToken(ctx context.Context, id string, by AuthenticatedReviewer) error {
	return s.audited(ctx, "reviewer_token_revoked", by, map[string]string{"token_id": id}, func(q *sqlcgen.Queries) error {
		rows, err := q.RevokeReviewerToken(ctx, id)
		if err != nil {
			return fmt.Errorf("store: revoke reviewer token: %w", err)
		}
		if rows == 0 {
			return fmt.Errorf("store: reviewer token %s not found or already revoked", id)
		}
		return nil
	})
}

// CountActiveReviewerTokens reports how many non-revoked tokens currently exist —
// used by the bootstrap flow (cmd/apiserver) to decide whether to mint a first
// token from REVIEWER_BOOTSTRAP_TOKEN.
func (s *Store) CountActiveReviewerTokens(ctx context.Context) (int64, error) {
	n, err := s.q.CountActiveReviewerTokens(ctx)
	if err != nil {
		return 0, fmt.Errorf("store: count active reviewer tokens: %w", err)
	}
	return n, nil
}

// CountEverEnrolledReviewerTokens reports how many tokens have a TOTP secret,
// counting revoked ones too — used by createToken (internal/api/tokens.go) to
// decide whether minting a new token requires a TOTP code from the caller.
// Zero means no device has ever been enrolled on this deployment: a fresh
// install, or one still carrying only pre-TOTP-migration tokens. Either way
// the operator has no enrolled device to prove possession of, so token
// creation can't require one without becoming unbootstrappable.
//
// "Ever", not "currently active", is load-bearing: revocation is bearer-only
// by design (it "only reduces authority"), so an active-only count would let
// anyone holding a stolen bearer token revoke every enrolled device, reopen
// this gate, and self-enroll a replacement. Because revoked rows are retained
// rather than deleted, this count is monotonic and nothing reachable over the
// API can lower it.
func (s *Store) CountEverEnrolledReviewerTokens(ctx context.Context) (int64, error) {
	n, err := s.q.CountEverEnrolledReviewerTokens(ctx)
	if err != nil {
		return 0, fmt.Errorf("store: count ever-enrolled reviewer tokens: %w", err)
	}
	return n, nil
}
