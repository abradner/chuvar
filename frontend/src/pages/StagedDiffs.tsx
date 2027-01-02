import { useEffect, useRef, useState } from "react";
import { api, ApiError, type Fact, type StagedDiff, type Summaries } from "../api/client";
import { promptSecondFactor } from "./secondFactor";

const VERDICT_LABEL: Record<string, string> = {
  novel: "Novel",
  duplicate: "Duplicate",
  contradiction: "⚠ Contradiction — review carefully",
};

// As in backend/internal/api: how many proposals one second factor can approve.
const MAX_APPROVED_AT_ONCE = 20;

type TargetFactState = { status: "loading" } | { status: "loaded"; fact: Fact } | { status: "error"; message: string };

export function StagedDiffsPage() {
  const [diffs, setDiffs] = useState<StagedDiff[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  // Ids that the reviewer has ticked, one by one. There is no "select all": each proposal has to be read.
  const [selected, setSelected] = useState<string[]>([]);
  const [approvingSelected, setApprovingSelected] = useState(false);
  // The proposal that kept the last approval from going through, and why.
  const [refused, setRefused] = useState<{ id: string; message: string } | null>(null);
  // Keyed by target_fact_id, not diff id — several diffs could (in principle)
  // target the same fact, and there's no reason to fetch it twice.
  const [targetFacts, setTargetFacts] = useState<Record<string, TargetFactState>>({});

  // null until the server has answered, and if it could not.
  const [summaries, setSummaries] = useState<Summaries | null>(null);
  const summariesAsked = useRef(0);

  // Only the latest request counts: an older one can be answered last.
  const loadSummaries = () => {
    const asked = ++summariesAsked.current;
    const set = (s: Summaries | null) => {
      if (asked === summariesAsked.current) setSummaries(s);
    };
    api.getSummaries().then(set, () => set(null));
  };

  const reload = () => {
    setLoading(true);
    loadSummaries();
    api
      .listStagedDiffs("pending")
      .then((d) => {
        setDiffs(d);
        // A successful reload clears any error banner left over from an earlier
        // failed load — otherwise a stale error sits above a perfectly good list.
        setError(null);
      })
      .catch((e: unknown) => setError(e instanceof ApiError ? e.message : String(e)))
      .finally(() => setLoading(false));
  };

  useEffect(reload, []);

  // Fetch the current content of every target_fact_id this batch of diffs
  // references, so a reviewer sees what Approve would actually replace instead of
  // an opaque UUID — a diff with a target is a supersession, not just a new fact,
  // and that wasn't visible anywhere in this UI before. Only fetches IDs not
  // already in targetFacts, so this doesn't re-fetch on every unrelated re-render.
  useEffect(() => {
    const missing = [...new Set(diffs.map((d) => d.target_fact_id).filter((id): id is string => !!id))].filter(
      (id) => !(id in targetFacts),
    );
    if (missing.length === 0) return;

    setTargetFacts((prev) => {
      const next = { ...prev };
      for (const id of missing) next[id] = { status: "loading" };
      return next;
    });

    for (const id of missing) {
      api
        .getFact(id)
        .then((fact) => setTargetFacts((prev) => ({ ...prev, [id]: { status: "loaded", fact } })))
        .catch((e: unknown) =>
          setTargetFacts((prev) => ({
            ...prev,
            [id]: { status: "error", message: e instanceof ApiError ? e.message : String(e) },
          })),
        );
    }
    // targetFacts is intentionally excluded: it's this effect's own output, and
    // including it would re-run the effect every time a fetch resolves.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [diffs]);

  const decide = async (id: string, action: "approve" | "reject") => {
    // approveStagedDiff and approveStagedDiffs are the only paths (besides tests) that turn a staged
    // diff into a real fact, so they're gated behind requireStrongFactor the
    // same as a grant approval — reject isn't, since it only discards a
    // proposal. promptSecondFactor is the shared TOTP-or-passkey ceremony.
    setBusyId(id);
    setError(null);
    setRefused(null);
    try {
      if (action === "approve") {
        const factor = await promptSecondFactor("approve");
        if (factor === null) return;
        await api.approveStagedDiff(id, factor);
        loadSummaries(); // there is one more fact, or another one
      } else {
        await api.rejectStagedDiff(id);
      }
      setDiffs((prev) => prev.filter((d) => d.id !== id));
      setSelected((prev) => prev.filter((s) => s !== id));
    } catch (e) {
      setError(e instanceof ApiError ? e.message : String(e));
    } finally {
      setBusyId(null);
    }
  };

  const approveSelected = async () => {
    // What was ticked when the button was pressed. The boxes are disabled until this is done.
    const ids = selected;
    setApprovingSelected(true);
    setError(null);
    setRefused(null);
    try {
      const factor = await promptSecondFactor(`approve ${ids.length} proposals`);
      if (factor === null) return;
      await api.approveStagedDiffs(ids, factor);
      loadSummaries();
      setDiffs((prev) => prev.filter((d) => !ids.includes(d.id)));
      setSelected([]);
    } catch (e) {
      if (e instanceof ApiError && e.diffId) {
        // Without that one the others can be tried again at once.
        setRefused({ id: e.diffId, message: e.message });
        setSelected((prev) => prev.filter((s) => s !== e.diffId));
        setError("Nothing was approved, because of one proposal. It is marked below, and no longer selected.");
      } else {
        setError(e instanceof ApiError ? e.message : String(e));
      }
    } finally {
      setApprovingSelected(false);
    }
  };

  const busy = approvingSelected || busyId !== null;

  if (loading) return <p>Loading…</p>;

  return (
    <section>
      <h2>Pending review</h2>
      {error && <p className="error">{error}</p>}
      {diffs.length === 0 && <p className="empty">Nothing waiting for review.</p>}
      {summaries !== null && summaries.facts_without > 0 && (
        <p>
          Approved facts without a summary: {summaries.facts_without}. Callers at “summary” depth can’t find them.
        </p>
      )}
      {diffs.length > 1 && (
        <div className="actions for-selected">
          <button disabled={busy || selected.length === 0} onClick={approveSelected}>
            Approve selected ({selected.length})
          </button>
          {selected.length >= MAX_APPROVED_AT_ONCE && <span>At most {MAX_APPROVED_AT_ONCE} at once.</span>}
        </div>
      )}
      <ul className="diff-list">
        {diffs.map((d) => {
          const target = d.target_fact_id ? targetFacts[d.target_fact_id] : undefined;
          // Approval is blocked until a target fact (if any) has actually been
          // fetched and confirmed — approving blind on an unresolved or failed
          // target lookup is exactly the "unknowingly supersede something" risk
          // this whole panel exists to prevent.
          const targetUnresolved = !!d.target_fact_id && target?.status !== "loaded";
          const isSelected = selected.includes(d.id);
          return (
            <li key={d.id} className="diff-card">
              <p className="diff-meta">
                <span className="proposer">from {d.subject}</span>
              </p>
              {d.target_fact_id && (
                <div className="target-fact">
                  <p className="target-fact-label">This replaces an existing fact:</p>
                  {target?.status === "loading" && <p>Loading target fact…</p>}
                  {target?.status === "error" && (
                    <p className="error">Could not load target fact: {target.message}</p>
                  )}
                  {target?.status === "loaded" && (
                    <p className="diff-content old-content">{target.fact.content}</p>
                  )}
                </div>
              )}
              <p className="diff-content" id={`proposal-${d.id}`}>
                {d.content}
              </p>
              {summaries === null && (
                <p className="diff-meta">
                  Not known whether this fact will have a summary. Without one, callers at “summary” depth can’t find it.
                </p>
              )}
              {summaries?.written === false && (
                <p className="diff-meta">
                  This fact will have no summary: callers at “summary” depth can’t find it.
                </p>
              )}
              {refused?.id === d.id && <p className="error">{refused.message}</p>}
              <p className="diff-meta">
                <span className="scopes">{d.proposed_scopes.join(", ")}</span>
                {d.dedupe_verdict && (
                  <span className={`verdict verdict-${d.dedupe_verdict}`}>
                    {VERDICT_LABEL[d.dedupe_verdict] ?? d.dedupe_verdict}
                  </span>
                )}
              </p>
              <div className="actions">
                {diffs.length > 1 && (
                  <label>
                    <input
                      type="checkbox"
                      aria-describedby={`proposal-${d.id}`}
                      checked={isSelected}
                      disabled={busy || targetUnresolved || (!isSelected && selected.length >= MAX_APPROVED_AT_ONCE)}
                      onChange={() =>
                        setSelected((prev) => (prev.includes(d.id) ? prev.filter((s) => s !== d.id) : [...prev, d.id]))
                      }
                    />
                    Select
                  </label>
                )}
                <button disabled={busy || targetUnresolved} onClick={() => decide(d.id, "approve")}>
                  Approve
                </button>
                <button disabled={busy} onClick={() => decide(d.id, "reject")} className="secondary">
                  Reject
                </button>
              </div>
            </li>
          );
        })}
      </ul>
    </section>
  );
}
