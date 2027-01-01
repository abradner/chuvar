// The data side of the Grants feature: fetching, state, domain rules and the
// prompts that guard each change. No JSX (AGENTS.md §6, "UI component
// standard"); everything UI-shaped lives in GrantsView.
import { useEffect, useState } from "react";
import { api, ApiError, type Grant, type GrantRequest } from "../../api/client";
import { promptSecondFactor } from "../secondFactor";

// Re-exported so the view can type its props without importing from api/.
export type { Grant, GrantRequest };

// The "New grant" form as typed. Checking it is this hook's job, not the view's.
export interface NewGrant {
  scopes: string;
  depth: string;
  ttlMinutes: string;
}

export function useGrants() {
  const [subject, setSubject] = useState("agent-a");
  const [grants, setGrants] = useState<Grant[]>([]);
  const [requests, setRequests] = useState<GrantRequest[]>([]);
  // Load errors and form/mutation errors are separate state on purpose: the list
  // effect re-runs on subject changes and refreshKey bumps, and a successful load
  // clearing a shared error would also erase an unrelated validation or
  // create/revoke error the operator is still reading (flagged by review on #13).
  // Each banner is cleared only by its own path. requestsLoadError is further
  // split out from loadError for the same reason, one level down: the grants
  // effect and the grant-requests effect both bump on refreshKey and run
  // independently, so a shared error here had the identical bug reintroduced —
  // a grant-requests fetch failing, then a grants fetch succeeding a moment
  // later, would silently clear the request-list failure the operator hadn't
  // even seen yet. Found in review (reported independently by two reviewers).
  const [loadError, setLoadError] = useState<string | null>(null);
  const [requestsLoadError, setRequestsLoadError] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);

  // refreshKey exists so create/revoke can trigger a reload through the exact
  // same cancellable effect the subject field uses, instead of firing a separate,
  // uncancelled fetch. The old separate reload() captured `subject` from the
  // render that started the mutation — if the operator changed subjects while a
  // revoke/create was in flight, that stale closure could resolve after the
  // subject-change effect and overwrite the new subject's list with the old
  // one's. Bumping refreshKey re-runs this effect with the *current* subject,
  // and its own AbortController still supersedes any request that's now stale.
  const [refreshKey, setRefreshKey] = useState(0);
  useEffect(() => {
    const controller = new AbortController();
    api
      .listGrants(subject.trim(), controller.signal)
      .then((g) => {
        setGrants(g);
        // A successful load clears any stale banner from an earlier failed load —
        // and only that banner; form/mutation errors live in `error` and survive.
        setLoadError(null);
      })
      .catch((e: unknown) => {
        if (e instanceof DOMException && e.name === "AbortError") return;
        setLoadError(e instanceof ApiError ? e.message : String(e));
      });
    return () => controller.abort();
  }, [subject, refreshKey]);

  // Pending grant requests are shown across all subjects, not just the one typed
  // into the Subject field above — a request is exactly the thing that tells the
  // operator a new subject exists and wants access, so filtering it by the
  // subject field would hide the requests most worth seeing.
  useEffect(() => {
    const controller = new AbortController();
    api
      .listGrantRequests("pending", controller.signal)
      .then((r) => {
        setRequests(r);
        setRequestsLoadError(null);
      })
      .catch((e: unknown) => {
        if (e instanceof DOMException && e.name === "AbortError") return;
        setRequestsLoadError(e instanceof ApiError ? e.message : String(e));
      });
    return () => controller.abort();
  }, [refreshKey]);

  const decideRequest = async (id: string, action: "approve" | "deny") => {
    // Approving requires the device-local second factor (requireStrongFactor,
    // backend/internal/api/api.go) — deny doesn't, since it only reduces
    // authority, not the self-escalation vector the gate exists for.
    // promptSecondFactor is the shared TOTP-or-passkey ceremony; still a
    // deliberately minimal stopgap UI.
    setBusyId(id);
    setError(null);
    try {
      if (action === "approve") {
        const factor = await promptSecondFactor("approve");
        if (factor === null) return;
        await api.approveGrantRequest(id, factor);
      } else {
        await api.denyGrantRequest(id);
      }
      setRequests((prev) => prev.filter((r) => r.id !== id));
      // An approval creates a real grant, which may belong to the subject
      // currently shown below — refresh that list too.
      setRefreshKey((k) => k + 1);
    } catch (e) {
      setError(e instanceof ApiError ? e.message : String(e));
    } finally {
      setBusyId(null);
    }
  };

  const revoke = async (id: string) => {
    setBusyId(id);
    setError(null);
    try {
      await api.revokeGrant(id);
      setRefreshKey((k) => k + 1);
    } catch (e) {
      setError(e instanceof ApiError ? e.message : String(e));
    } finally {
      setBusyId(null);
    }
  };

  // renewGrant requires a TTL, unlike createGrant's optional one (the backend
  // rejects a missing/non-positive ttl_seconds — see api/client.ts's comment),
  // so this prompts for minutes the same way createGrant's form field does,
  // then a second factor the same way decideRequest's approve path does. Two
  // sequential ceremonies, same deliberately-minimal stopgap UI as the rest
  // of this page.
  const renew = async (id: string) => {
    const minutesInput = window.prompt("Renew for how many minutes?");
    if (!minutesInput) return;
    const minutes = Number(minutesInput);
    if (!Number.isInteger(minutes) || minutes <= 0) {
      setError("TTL must be a positive whole number of minutes");
      return;
    }

    setBusyId(id);
    setError(null);
    try {
      const factor = await promptSecondFactor("renew");
      if (factor === null) return;
      await api.renewGrant(id, minutes * 60, factor);
      setRefreshKey((k) => k + 1);
    } catch (e) {
      setError(e instanceof ApiError ? e.message : String(e));
    } finally {
      setBusyId(null);
    }
  };

  // Mirrors the backend's grantExpiryWarningWindow (internal/api/events.go) —
  // no shared source of truth between the two, so this is a best-effort visual
  // hint kept conceptually in sync by convention, not a value either side reads
  // from the other. Purely cosmetic (a "renew soon" nudge); the backend's own
  // SSE grant_expiring event is what pushbridge/approver actually act on, and
  // this page doesn't consume SSE at all (events.go's own doc comment on why:
  // EventSource can't set an Authorization header without a polyfill).
  const expiringWarningWindowMs = 24 * 60 * 60 * 1000;
  const isExpiringSoon = (g: Grant) =>
    g.active && g.expires_at != null && new Date(g.expires_at).getTime() - Date.now() <= expiringWarningWindowMs;

  // Resolves to whether the grant was created, so the view knows to clear its field.
  const create = async ({ scopes: scopeList, depth, ttlMinutes }: NewGrant) => {
    setError(null);

    const scopes = scopeList
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    if (scopes.length === 0) {
      setError("At least one scope is required");
      return false;
    }

    // A non-numeric or blank TTL must not silently become "no expiry" — this
    // product's whole premise is time-boxed access, so a typo here creating a
    // permanent grant with no error shown would be exactly the wrong failure
    // mode. Number("") is 0 and Number("abc") is NaN; both need to be rejected
    // explicitly rather than falling through to `undefined` (no expiry).
    // Number.isInteger (not isFinite) also rejects decimal minutes — the backend's
    // ttl_seconds is an integer, and something like "0.1" minutes * 60 can land on
    // a non-integer number of seconds (floating-point rounding) that fails the
    // backend's JSON decode instead of surfacing a clear validation message here.
    let ttlSeconds: number | undefined;
    if (ttlMinutes.trim() !== "") {
      const minutes = Number(ttlMinutes);
      if (!Number.isInteger(minutes) || minutes <= 0) {
        setError("TTL must be a positive whole number of minutes, or left blank for no expiry");
        return false;
      }
      ttlSeconds = minutes * 60;
    }

    // createGrant is a direct capability grant — the same requireStrongFactor
    // gate as approving a grant request (it's the other REST path that ever
    // creates a real grant; see the backend's Routes doc comment).
    setCreating(true);
    try {
      const factor = await promptSecondFactor("create this grant");
      if (factor === null) return false;
      await api.createGrant(subject.trim(), scopes, depth, factor, ttlSeconds);
      setRefreshKey((k) => k + 1);
      return true;
    } catch (e) {
      setError(e instanceof ApiError ? e.message : String(e));
      return false;
    } finally {
      setCreating(false);
    }
  };

  return {
    subject,
    setSubject,
    grants,
    requests,
    loadError,
    requestsLoadError,
    error,
    busyId,
    creating,
    isExpiringSoon,
    decideRequest,
    revoke,
    renew,
    create,
  };
}
