// The data side of the Grants feature: fetching, state, domain rules and the
// prompts that guard each change. No JSX (AGENTS.md §6, "UI component
// standard"); everything UI-shaped lives in GrantsView.
import { useEffect, useState } from "react";
import { api, ApiError, type Grant, type GrantRequest } from "../../api/client";
import { tick, usePagedList } from "../paging/usePagedList";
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
  const [requests, setRequests] = useState<GrantRequest[]>([]);
  // Load errors and form/mutation errors are separate state on purpose: the
  // lists load again after each change, and a successful load clearing a shared
  // error would also erase an unrelated validation or create/revoke error the
  // operator is still reading (flagged by review on #13). Each banner is cleared
  // only by its own path. For the same reason, one level down, the grants and the
  // requests each have a load error of their own (the grants' is usePagedList's
  // loadError): they load independently, and with a shared one a grant-requests
  // fetch failing, then a grants fetch succeeding a moment later, would silently
  // clear the request-list failure the operator hadn't even seen yet. Found in
  // review (reported independently by two reviewers).
  const [requestsLoadError, setRequestsLoadError] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  // The grants and requests that are being changed. Each is locked by itself: a
  // dialog that nobody answers must not keep another grant from being revoked.
  const [busyIds, setBusyIds] = useState<string[]>([]);
  const lock = (id: string) => setBusyIds((ids) => [...ids, id]);
  const unlock = (id: string) => setBusyIds((ids) => ids.filter((other) => other !== id));
  const [creating, setCreating] = useState(false);

  // A change must not load a list by itself: it would do so for the subject of
  // the render that started it, and if the operator changed subjects in the
  // meantime, its answer could overwrite the new subject's list with the old
  // one's. So `refresh`, below, only asks for a reload. The effects that load the
  // lists do the rest, with the *current* subject, and supersede any request
  // that's now stale: usePagedList's for the grants, and for the requests the one
  // below, which runs again when refreshKey changes.
  const [refreshKey, setRefreshKey] = useState(0);
  // When each grant was revoked that has been seen revoked, by a change made here
  // or in any list. Nothing makes a revoked grant active again, so this holds over
  // whatever a later answer says of it.
  const [revokedAt, setRevokedAt] = useState<Record<string, string>>({});
  const { items, reload, ...list } = usePagedList(async (cursor, signal) => {
    const page = await api.listGrants(subject.trim(), cursor, signal);
    const revoked: Record<string, string> = {};
    for (const g of page.items) if (g.revoked_at) revoked[g.id] = g.revoked_at;
    setRevokedAt((prev) => ({ ...prev, ...revoked }));
    return page;
  }, subject.trim());
  const grants = items.map((g) => (revokedAt[g.id] ? { ...g, active: false, revoked_at: revokedAt[g.id] } : g));
  const refresh = (...confirmed: Parameters<typeof reload>) => {
    reload(...confirmed);
    setRefreshKey((k) => k + 1);
  };

  // Puts in a grant that the API has confirmed, if the list of its subject is
  // shown and hasn't got it: above the first one that isn't newer. Only for
  // `refresh`: the list makes no claim about what comes after its rows until it
  // has loaded again, and then these rows are gone.
  const including = (grant: Grant) => (shown: Grant[], shownSubject: string) => {
    if (grant.subject !== shownSubject || shown.some((g) => g.id === grant.id)) return shown;
    const below = shown.findIndex((g) => Date.parse(g.created_at) <= Date.parse(grant.created_at));
    return below < 0 ? [...shown, grant] : [...shown.slice(0, below), grant, ...shown.slice(below)];
  };

  // Waits for a change that has been sent. If it fails, everything is loaded
  // again when the change may have been made all the same (no answer, a server
  // error), or when the API says that things aren't as shown here (409). After
  // any other refusal nothing has changed.
  const sent = async <R>(change: Promise<R>): Promise<R> => {
    try {
      return await change;
    } catch (e) {
      if (!(e instanceof ApiError) || e.status === 409 || e.status >= 500) refresh();
      throw e;
    }
  };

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
    lock(id);
    setError(null);
    try {
      if (action === "approve") {
        const factor = await promptSecondFactor("approve");
        if (factor === null) return;
        // An approval creates a real grant, which may belong to the subject
        // currently shown below — refresh that list too.
        const sentAt = tick();
        refresh(including(await sent(api.approveGrantRequest(id, factor))), sentAt);
      } else {
        await sent(api.denyGrantRequest(id));
        refresh();
      }
      setRequests((prev) => prev.filter((r) => r.id !== id));
    } catch (e) {
      setError(e instanceof ApiError ? e.message : String(e));
    } finally {
      unlock(id);
    }
  };

  const revoke = async (id: string) => {
    const grant = grants.find((g) => g.id === id);
    lock(id);
    setError(null);
    try {
      await sent(api.revokeGrant(id));
      // The API answers without the grant, so the time is this browser's, and the
      // rest is as it was shown. No sentAt: a revocation shows in a newer list too.
      setRevokedAt((prev) => ({ ...prev, [id]: new Date().toISOString() }));
      refresh(grant && including(grant));
    } catch (e) {
      // With the subject of the grant, which may no longer be the one shown.
      setError(`${subject.trim()}: ${e instanceof ApiError ? e.message : String(e)}`);
    } finally {
      unlock(id);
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

    lock(id);
    setError(null);
    try {
      const factor = await promptSecondFactor("renew");
      if (factor === null) return;
      const sentAt = tick();
      const renewed = await sent(api.renewGrant(id, minutes * 60, factor));
      refresh((...shown) => including(renewed)(...shown).map((g) => (g.id === id ? renewed : g)), sentAt);
    } catch (e) {
      setError(e instanceof ApiError ? e.message : String(e));
    } finally {
      unlock(id);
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
      const sentAt = tick();
      refresh(including(await sent(api.createGrant(subject.trim(), scopes, depth, factor, ttlSeconds))), sentAt);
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
    list,
    requests,
    requestsLoadError,
    error,
    busyIds,
    // A grant that is being loaded again may not be as shown.
    grantsLocked: list.status === "loading",
    creating,
    isExpiringSoon,
    decideRequest,
    revoke,
    renew,
    create,
    reload: () => refresh(),
  };
}
