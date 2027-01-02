// The view of the Grants feature: props in, JSX out. It imports nothing from
// api/, and holds no state beyond the "New grant" fields; every rule about
// *when* things may happen lives in useGrants (AGENTS.md §6, "UI component
// standard").
import { type FormEvent, useState } from "react";
import { focusFirstNew } from "../paging/focusFirstNew";
import { LoadMore } from "../paging/LoadMore";
import type { Grant, GrantRequest, NewGrant } from "./useGrants";

export interface GrantsViewProps {
  subject: string;
  grants: Grant[];
  list: {
    status: "loading" | "loaded" | "failed";
    loadError: string | null;
    hasMore: boolean;
    offer: "more" | "reload" | null;
    loadingMore: boolean;
    loadMoreError: string | null;
    firstNewId?: string;
    loadMore: () => void;
  };
  requests: GrantRequest[];
  requestsLoadError: string | null;
  error: string | null;
  // The grants and requests that are being changed.
  busyIds: string[];
  // No grant can be changed for now.
  grantsLocked: boolean;
  creating: boolean;
  isExpiringSoon: (g: Grant) => boolean;
  onSubjectChange: (subject: string) => void;
  onApproveRequest: (id: string) => void;
  onDenyRequest: (id: string) => void;
  onRenew: (id: string) => void;
  onRevoke: (id: string) => void;
  // Resolves to whether the grant was created, so the view knows to clear its scopes field.
  onCreate: (grant: NewGrant) => Promise<boolean>;
  onReload: () => void;
}

// Says what is known, and no more. The API pages towards older grants, so one
// that was made in the meantime isn't counted; "all" would be too much.
function describeList({ status, hasMore }: GrantsViewProps["list"], count: number): string | null {
  if (status === "loading") return "Loading grants…";
  if (count === 0) return null;
  if (status === "failed") return "These grants were loaded earlier. Some may have changed since, or be missing.";
  return `${count} ${count === 1 ? "grant" : "grants"} loaded. There are ${hasMore ? "" : "no "}older ones.`;
}

export function GrantsView({
  subject,
  grants,
  list,
  requests,
  requestsLoadError,
  error,
  busyIds,
  grantsLocked,
  creating,
  isExpiringSoon,
  onSubjectChange,
  onApproveRequest,
  onDenyRequest,
  onRenew,
  onRevoke,
  onCreate,
  onReload,
}: GrantsViewProps) {
  const [newScopes, setNewScopes] = useState("");
  const [newDepth, setNewDepth] = useState("facts");
  const [newTTLMinutes, setNewTTLMinutes] = useState("");

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (await onCreate({ scopes: newScopes, depth: newDepth, ttlMinutes: newTTLMinutes })) setNewScopes("");
  };

  return (
    <section>
      <h2>Grants</h2>
      {list.loadError && <p className="error">{list.loadError}</p>}
      {requestsLoadError && <p className="error">{requestsLoadError}</p>}
      {error && <p className="error">{error}</p>}

      {requests.length > 0 && (
        <>
          <h3>Requested by agents</h3>
          <ul className="grant-request-list">
            {requests.map((r) => (
              <li key={r.id} className="grant-card">
                <p className="diff-meta">
                  <span className="proposer">from {r.subject}</span>
                </p>
                <p className="scopes">{r.requested_scopes.join(", ")}</p>
                <p className="grant-meta">
                  depth: {r.depth}
                  {r.requested_ttl_seconds != null && ` · ${Math.round(r.requested_ttl_seconds / 60)} min`}
                </p>
                {r.justification && <p className="diff-content">{r.justification}</p>}
                <div className="actions">
                  <button disabled={busyIds.includes(r.id)} onClick={() => onApproveRequest(r.id)}>
                    Approve
                  </button>
                  <button disabled={busyIds.includes(r.id)} onClick={() => onDenyRequest(r.id)} className="secondary">
                    Deny
                  </button>
                </div>
              </li>
            ))}
          </ul>
        </>
      )}

      <label className="subject-field">
        Subject
        <input value={subject} onChange={(e) => onSubjectChange(e.target.value)} placeholder="agent-a" />
      </label>

      {/* Always there, if empty, so that a screen reader announces what changes in it. */}
      <p role="status" className="list-count">
        {describeList(list, grants.length)}
      </p>
      <ul className="grant-list">
        {grants.map((g) => (
          <li key={g.id} className="grant-card" ref={g.id === list.firstNewId ? focusFirstNew : undefined}>
            <p className="scopes">{g.scopes.join(", ")}</p>
            <p className="grant-meta">
              depth: {g.depth} · {g.active ? "active" : g.revoked_at ? "revoked" : "expired"}
              {g.expires_at && ` · expires ${new Date(g.expires_at).toLocaleString()}`}
              {isExpiringSoon(g) && <span className="expiring-soon"> · expiring soon</span>}
            </p>
            {g.active && (
              <div className="actions">
                <button disabled={grantsLocked || busyIds.includes(g.id)} onClick={() => onRenew(g.id)}>
                  Renew
                </button>
                <button disabled={grantsLocked || busyIds.includes(g.id)} onClick={() => onRevoke(g.id)} className="secondary">
                  Revoke
                </button>
              </div>
            )}
          </li>
        ))}
        {grants.length === 0 && list.status === "loaded" && !list.hasMore && (
          <li className="empty">No grants for this subject.</li>
        )}
      </ul>
      <LoadMore
        offer={list.offer}
        loading={list.loadingMore || list.status === "loading"}
        error={list.loadMoreError}
        onLoadMore={list.loadMore}
        onReload={onReload}
      />

      <form onSubmit={submit} className="new-grant-form">
        <h3>New grant</h3>
        <label>
          Scopes (comma-separated)
          <input
            value={newScopes}
            onChange={(e) => setNewScopes(e.target.value)}
            placeholder="identity.basic, projects.spritz.read"
          />
        </label>
        <label>
          Depth
          <select value={newDepth} onChange={(e) => setNewDepth(e.target.value)}>
            <option value="summary">summary</option>
            <option value="facts">facts</option>
            <option value="full">full</option>
          </select>
        </label>
        <label>
          TTL (minutes, blank = no expiry)
          {/* type="text" rather than type="number" is deliberate: a native number
              input silently blocks form submission on an out-of-range/invalid
              value (varies by browser) before our own onSubmit handler ever runs,
              so the clearer, consistently-styled validation message below never
              gets a chance to show. inputMode still gives mobile keyboards the
              numeric layout; useGrants' validation is the single source of truth
              for what counts as valid. */}
          <input
            type="text"
            inputMode="numeric"
            value={newTTLMinutes}
            onChange={(e) => setNewTTLMinutes(e.target.value)}
          />
        </label>
        <button type="submit" disabled={creating}>
          Create grant
        </button>
      </form>
    </section>
  );
}
