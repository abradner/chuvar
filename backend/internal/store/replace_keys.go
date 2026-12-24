package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/abradner/chuvar/backend/internal/custody"
	"github.com/abradner/chuvar/backend/internal/store/sqlcgen"
)

// NewFactors are the only keys that open the vault after ReplaceKeys. Recovery may
// be nil only if the vault has no recovery phrase now. The custody key is then the only
// way in.
type NewFactors struct {
	Custody  *custody.Key
	Label    string
	Recovery *custody.Key
}

// Replacement is what one run of ReplaceKeys did. With ErrCommitUnconfirmed it is what
// that run may have done; ReplacementSaved tells.
type Replacement struct {
	Values     int    // how many values were sealed again
	CustodyKey string // the id that this run gave the new custody key
}

// ReplaceKeys replaces every key the vault has and seals every value again. It is
// for after a theft: someone with an enrolled key and an old copy of the database
// has the root key and the data keys too, so nothing from before may open anything
// after. Anything less than all of them would leave a way in.
//
// It is one transaction. Until it commits nothing has changed, however it stops,
// and before that it opens the vault afresh with the new factors and reads every
// value back, because afterwards the old keys are gone. Writes that seal something
// wait for it, and are then refused (Store.sealer).
//
// It reaches only the live database: old copies stay readable to whoever has an old
// key, and the replaced bytes stay on disk until the tables are rewritten
// (docs/operations.md, "If a key was stolen"). An error means nothing changed,
// except ErrCommitUnconfirmed.
//
// progress is called before each value, and before each page of them is read, with the
// number of values done so far, out of twice Values: each is sealed, then read back.
func (s *Store) ReplaceKeys(ctx context.Context, opener *custody.Key, with NewFactors, progress func(done int)) (Replacement, error) {
	return s.replaceKeys(ctx, opener, with, progress, sealPageSize)
}

func (s *Store) replaceKeys(ctx context.Context, opener *custody.Key, with NewFactors, progress func(int), pageSize int32) (Replacement, error) {
	if with.Custody == nil {
		return Replacement{}, errors.New("store: replace keys: no new custody key supplied")
	}
	var run Replacement
	err := s.vaultTx(ctx, func(q *sqlcgen.Queries) error {
		oldRoot, by, err := openRootKey(ctx, q, opener)
		if err != nil {
			return err
		}
		defer oldRoot.Destroy()
		if err := refuseEnrolled(ctx, q, with); err != nil {
			return err
		}
		retiring, err := q.ListKEKWrappings(ctx)
		if err != nil {
			return fmt.Errorf("store: list vault keys: %w", err)
		}
		// Looked for in here, because another command can have made one a moment ago.
		if with.Recovery == nil && slices.ContainsFunc(retiring, func(w sqlcgen.KekWrapping) bool {
			return w.Kind == FactorRecovery && w.RetiredAt == nil
		}) {
			return ErrPhraseNeedsNew
		}

		rootRaw, err := custody.GenerateKey()
		if err != nil {
			return err
		}
		defer clear(rootRaw)
		root, err := custody.NewKey(append([]byte(nil), rootRaw...))
		if err != nil {
			return err
		}
		defer root.Destroy()

		oldKeys, newKeys := dataKeySet{}, dataKeySet{}
		defer oldKeys.destroy()
		defer newKeys.destroy()
		if err := replaceDataKeys(ctx, q, oldRoot, root, oldKeys, newKeys); err != nil {
			return err
		}
		values, err := eachSealedValue(ctx, q, pageSize, progress, func(purpose string, b custody.Binding, sealed []byte) ([]byte, error) {
			plain, err := oldKeys[purpose].OpenAAD(sealed, b)
			if err != nil {
				return nil, fmt.Errorf("does not open, so nothing was changed. Sealing the rest again would hide "+
					"that it is lost: %w", err)
			}
			defer clear(plain)
			return newKeys[purpose].SealAAD(plain, b)
		})
		if err != nil {
			return err
		}

		first, err := addWrapping(ctx, q, rootRaw, with.Custody, FactorCustody, with.Label)
		if err != nil {
			return err
		}
		if err := logKeyAdded(ctx, q, by, first); err != nil {
			return err
		}
		if with.Recovery != nil {
			phrase, err := addWrapping(ctx, q, rootRaw, with.Recovery, FactorRecovery, "recovery phrase")
			if err != nil {
				return err
			}
			if err := logKeyAdded(ctx, q, by, phrase); err != nil {
				return err
			}
		}
		for _, row := range retiring {
			if row.RetiredAt != nil {
				continue
			}
			if err := retire(ctx, q, by, row.ID); err != nil {
				return err
			}
		}
		if err := logVaultEvent(ctx, q, "vault_keys_replaced", by.ID, map[string]string{
			"custody_key": first.ID, "values": fmt.Sprint(values),
		}); err != nil {
			return err
		}
		run = Replacement{Values: values, CustodyKey: first.ID}
		return proveReplacement(ctx, q, with, values, pageSize, func(done int) { progress(values + done) })
	})
	if err != nil && !errors.Is(err, ErrCommitUnconfirmed) {
		return Replacement{}, err
	}
	return run, err
}

// ReplacementSaved reports whether a run that ended in ErrCommitUnconfirmed was saved after
// all. Which keys work does not show that, because other commands can change them. The
// run's record does: its id was new, and nobody else had seen it if it was not saved.
// It waits for the run's transaction to end, like everything that takes the vault's lock.
func (s *Store) ReplacementSaved(ctx context.Context, run Replacement) (saved bool, err error) {
	err = s.vaultTx(ctx, func(q *sqlcgen.Queries) error {
		saved, err = q.KeysReplacedWith(ctx, run.CustodyKey)
		return err
	})
	if err != nil {
		return false, fmt.Errorf("store: look for this replacement of the keys: %w", err)
	}
	return saved, nil
}

// KeysReplacedWith reports whether ReplaceKeys enrolled this custody key. That it opens
// the vault does not show it: AddCustodyKey enrols keys too, and leaves the data keys
// as they are.
func (s *Store) KeysReplacedWith(ctx context.Context, custodyKey string) (bool, error) {
	replaced, err := s.q.KeysReplacedWith(ctx, custodyKey)
	if err != nil {
		return false, fmt.Errorf("store: look for a replacement of the keys: %w", err)
	}
	return replaced, nil
}

// openRootKey is openRoot for callers that need the root key as a key.
func openRootKey(ctx context.Context, q *sqlcgen.Queries, factor *custody.Key) (*custody.Key, KeyWrapping, error) {
	raw, wrapping, err := openRoot(ctx, q, factor)
	if err != nil {
		return nil, KeyWrapping{}, err
	}
	key, err := custody.NewKey(raw)
	return key, wrapping, err
}

// refuseEnrolled makes sure the new factors are new. A key that opened the vault
// until now may be the one that was stolen.
func refuseEnrolled(ctx context.Context, q *sqlcgen.Queries, with NewFactors) error {
	for _, factor := range []*custody.Key{with.Custody, with.Recovery} {
		if factor == nil {
			continue
		}
		raw, existing, err := openRoot(ctx, q, factor)
		clear(raw)
		if err == nil {
			return &AlreadyEnrolledError{Existing: existing}
		}
		if !errors.Is(err, ErrFactorNotEnrolled) {
			return err
		}
	}
	return nil
}

// dataKeySet holds data keys by purpose.
type dataKeySet map[string]*custody.Key

func (d dataKeySet) destroy() {
	for _, key := range d {
		key.Destroy()
	}
}

// open unwraps every data key in rows with root.
func (d dataKeySet) open(root *custody.Key, rows []sqlcgen.DataKey) error {
	for _, row := range rows {
		key, err := root.UnwrapAAD(row.WrappedKey, dataKeyBinding(row.Purpose))
		if err != nil {
			return fmt.Errorf("store: the %q data key does not open, so nothing was changed: %w", row.Purpose, err)
		}
		d[row.Purpose] = key
	}
	for _, purpose := range dataKeyPurposes {
		if d[purpose] == nil {
			return fmt.Errorf("%w: %q, so nothing was changed; `vault upgrade` adds a key that is newer than the vault", ErrDataKeyMissing, purpose)
		}
	}
	return nil
}

// replaceDataKeys puts a new data key in place of each old one and fills both
// sets. It comes before any value is read, because it waits for the writes that
// are still sealing under the old keys.
func replaceDataKeys(ctx context.Context, q *sqlcgen.Queries, oldRoot, root *custody.Key, oldKeys, newKeys dataKeySet) error {
	rows, err := q.LockDataKeys(ctx)
	if err != nil {
		return busyOr(err, "lock data keys")
	}
	if err := oldKeys.open(oldRoot, rows); err != nil {
		return err
	}
	replaced := make([]sqlcgen.DataKey, 0, len(rows))
	for _, row := range rows {
		raw, err := custody.GenerateKey()
		if err != nil {
			return err
		}
		wrapped, err := root.WrapAAD(raw, dataKeyBinding(row.Purpose))
		clear(raw)
		if err != nil {
			return fmt.Errorf("store: wrap data key %q: %w", row.Purpose, err)
		}
		stored, err := q.ReplaceDataKey(ctx, sqlcgen.ReplaceDataKeyParams{Purpose: row.Purpose, WrappedKey: wrapped})
		if err != nil {
			return fmt.Errorf("store: replace data key %q: %w", row.Purpose, err)
		}
		replaced = append(replaced, stored)
	}
	return newKeys.open(root, replaced)
}

// proveReplacement opens the vault the way the next start will, from what is now
// stored, and reads every sealed value.
func proveReplacement(ctx context.Context, q *sqlcgen.Queries, with NewFactors, values int, pageSize int32, progress func(int)) error {
	root, _, err := openRootKey(ctx, q, with.Custody)
	if err != nil {
		return fmt.Errorf("store: the new custody key does not open the vault, so nothing was changed: %w", err)
	}
	defer root.Destroy()
	if with.Recovery != nil {
		raw, _, err := openRoot(ctx, q, with.Recovery)
		if err != nil {
			return fmt.Errorf("store: the new recovery phrase does not open the vault, so nothing was changed: %w", err)
		}
		clear(raw)
	}
	rows, err := q.ListDataKeys(ctx)
	if err != nil {
		return fmt.Errorf("store: list data keys: %w", err)
	}
	keys := dataKeySet{}
	defer keys.destroy()
	if err := keys.open(root, rows); err != nil {
		return err
	}
	read, err := eachSealedValue(ctx, q, pageSize, progress, func(purpose string, b custody.Binding, sealed []byte) ([]byte, error) {
		plain, err := keys[purpose].OpenAAD(sealed, b)
		if err != nil {
			return nil, fmt.Errorf("does not open with the new key, so nothing was changed: %w", err)
		}
		clear(plain)
		return sealed, nil
	})
	if err == nil && read != values {
		err = fmt.Errorf("store: %d values were sealed again but %d are there, so nothing was changed", values, read)
	}
	return err
}

// eachSealedValue calls do with every sealed value in the database, and stores what
// it returns if that differs. It returns how many values there are. Every sealed
// column has to be in here: ReplaceKeys loses whatever it does not visit.
func eachSealedValue(ctx context.Context, q *sqlcgen.Queries, pageSize int32, progress func(int),
	do func(purpose string, b custody.Binding, sealed []byte) ([]byte, error)) (n int, err error) {
	// visit replaces *sealed and reports whether it changed.
	visit := func(purpose string, b custody.Binding, sealed *[]byte) (bool, error) {
		progress(n)
		if *sealed == nil {
			return false, nil
		}
		out, err := do(purpose, b, *sealed)
		if err != nil {
			return false, fmt.Errorf("store: %s.%s of row %s %w", b.Table, b.Column, b.RowID, err)
		}
		n++
		changed := !bytes.Equal(out, *sealed)
		*sealed = out
		return changed, nil
	}
	secrets, err := q.ListReviewerTOTPSecrets(ctx)
	if err != nil {
		return n, fmt.Errorf("store: list totp secrets: %w", err)
	}
	for _, r := range secrets {
		changed, err := visit(DataKeyPurposeSecrets, totpBinding(r.ID), &r.TotpSecretEnc)
		if err != nil {
			return n, err
		}
		if changed {
			if _, err := q.ReplaceReviewerTOTPSecret(ctx, sqlcgen.ReplaceReviewerTOTPSecretParams{ID: r.ID, TotpSecretEnc: r.TotpSecretEnc}); err != nil {
				return n, fmt.Errorf("store: store totp secret of device %s: %w", r.ID, err)
			}
		}
	}

	err = eachPage(
		func(after *string) ([]sqlcgen.ListSealedFactsRow, error) {
			progress(n)
			return q.ListSealedFacts(ctx, sqlcgen.ListSealedFactsParams{After: after, Lim: pageSize})
		},
		func(r sqlcgen.ListSealedFactsRow) string { return r.ID },
		func(page []sqlcgen.ListSealedFactsRow) error {
			for _, r := range page {
				changed := false
				for _, v := range []struct {
					column sealedColumn
					sealed *[]byte
				}{{sealedFactContent, &r.ContentEnc}, {sealedFactSummary, &r.SummaryEnc}, {sealedFactEmbedding, &r.EmbeddingEnc}} {
					c, err := visit(DataKeyPurposeVault, v.column.binding(r.ID), v.sealed)
					if err != nil {
						return err
					}
					changed = changed || c
				}
				if changed {
					if err := q.ResealFact(ctx, sqlcgen.ResealFactParams{ID: r.ID, ContentEnc: r.ContentEnc, SummaryEnc: r.SummaryEnc, EmbeddingEnc: r.EmbeddingEnc}); err != nil {
						return fmt.Errorf("store: store facts row %s: %w", r.ID, err)
					}
				}
			}
			return nil
		})
	if err != nil {
		return n, err
	}

	err = eachPage(
		func(after *string) ([]sqlcgen.ListSealedDiffsRow, error) {
			progress(n)
			return q.ListSealedDiffs(ctx, sqlcgen.ListSealedDiffsParams{After: after, Lim: pageSize})
		},
		func(r sqlcgen.ListSealedDiffsRow) string { return r.ID },
		func(page []sqlcgen.ListSealedDiffsRow) error {
			for _, r := range page {
				changed, err := visit(DataKeyPurposeVault, sealedDiffContent.binding(r.ID), &r.ContentEnc)
				if err != nil {
					return err
				}
				if changed {
					if err := q.ResealDiff(ctx, sqlcgen.ResealDiffParams{ID: r.ID, ContentEnc: r.ContentEnc}); err != nil {
						return fmt.Errorf("store: store staged_diffs row %s: %w", r.ID, err)
					}
				}
			}
			return nil
		})
	if err != nil {
		return n, err
	}

	err = eachPage(
		func(after *string) ([]sqlcgen.ListSealedGrantRequestsRow, error) {
			progress(n)
			return q.ListSealedGrantRequests(ctx, sqlcgen.ListSealedGrantRequestsParams{After: after, Lim: pageSize})
		},
		func(r sqlcgen.ListSealedGrantRequestsRow) string { return r.ID },
		func(page []sqlcgen.ListSealedGrantRequestsRow) error {
			for _, r := range page {
				changed, err := visit(DataKeyPurposeVault, sealedJustification.binding(r.ID), &r.JustificationEnc)
				if err != nil {
					return err
				}
				if changed {
					if err := q.ResealGrantRequest(ctx, sqlcgen.ResealGrantRequestParams{ID: r.ID, JustificationEnc: r.JustificationEnc}); err != nil {
						return fmt.Errorf("store: store grant_requests row %s: %w", r.ID, err)
					}
				}
			}
			return nil
		})
	return n, err
}
