// Loads a listing the API returns in pages, for any page that shows one.
//
// The rule that everything here serves: the rows come from one load only, which
// starts at the first page and grows by the pages after it. Every start gets an
// identity of its own, and an answer counts only for the load that asked for it.
import { useEffect, useRef, useState } from "react";
import { ApiError, type Page } from "../../api/client";

interface List<T> {
  // The identity of this load: the moment it started, by `tick`. Not the key:
  // going from one list to another and back is two new loads, and the first
  // one's answers are out of date by then.
  load: number;
  key: string;
  // About the first page. Until it is there, `items` are rows from before.
  status: "loading" | "loaded" | "failed";
  // Cleared by the next load and by nothing else. Errors of what the page itself does are not in here.
  loadError: string | null;
  items: T[];
  // The load that `items` came from, which is an earlier one until this one has
  // its first page. 0 if none has answered yet.
  itemsFrom: number;
  nextCursor?: string;
  loadingMore: boolean;
  loadMoreError: string | null;
  // What the control below the list does, if there is one.
  offer: "more" | "reload" | null;
  // The first row that the last "load more" added.
  firstNewId?: string;
}

type FetchPage<T> = (cursor: string | undefined, signal: AbortSignal) => Promise<Page<T>>;

// Counts moments, so that it can be said which of two came first. No two are the same.
let moment = 0;
export const tick = () => ++moment;

const describe = (e: unknown) => (e instanceof ApiError ? e.message : String(e));

// The same request would be refused again, so trying it again is no use.
const refused = (e: unknown) => e instanceof ApiError && e.status >= 400 && e.status < 500;

const offerAfter = (page: Page<unknown>) => (page.next_cursor ? "more" : null);

function start<T>(key: string, before?: List<T>): List<T> {
  return {
    load: tick(),
    key,
    status: "loading",
    loadError: null,
    items: before?.items ?? [],
    itemsFrom: before?.itemsFrom ?? 0,
    loadingMore: false,
    loadMoreError: null,
    offer: before?.offer ?? null,
  };
}

// listKey says which list this is (a subject, a status). When it changes, the
// rows go at once: they must not stand under another list's name.
export function usePagedList<T extends { id: string }>(fetchPage: FetchPage<T>, listKey: string) {
  const [list, setList] = useState<List<T>>(() => start(listKey));
  // Set while rendering and not in an effect, so that what is on the screen is
  // never one step behind the key above it.
  if (list.key !== listKey) setList(start(listKey));

  // The one way in for an answer.
  const answer = (load: number, change: (list: List<T>) => Partial<List<T>>) =>
    setList((now) => (now.load === load ? { ...now, ...change(now) } : now));

  // Saves the work of requests nobody waits for any more. What keeps their
  // answers out is `answer`, above.
  const requests = useRef(new AbortController());

  const { load } = list;
  useEffect(() => {
    const controller = new AbortController();
    requests.current = controller;
    fetchPage(undefined, controller.signal).then(
      (page) =>
        answer(load, () => ({
          status: "loaded",
          items: page.items,
          itemsFrom: load,
          nextCursor: page.next_cursor,
          offer: offerAfter(page),
        })),
      (e: unknown) => {
        // Our own doing, not a failure. In development React runs each effect
        // twice, and then it even belongs to the current load.
        if (controller.signal.aborted) return;
        answer(load, () => ({ status: "failed", loadError: describe(e), offer: "reload" }));
      },
    );
    return () => controller.abort();
    // A load is asked for once, with the fetchPage of the render that started it.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [load]);

  const loadMore = async () => {
    // There is no cursor while the list is loading, or after that has failed.
    const cursor = list.nextCursor;
    if (!cursor || list.loadingMore || list.offer !== "more") return;
    // A second click before the button could say "Loading…" asks for the same
    // page again. Whichever answer comes first moves the cursor on.
    const answerHere = (change: (list: List<T>) => Partial<List<T>>) =>
      answer(load, (now) => (now.nextCursor === cursor ? change(now) : {}));
    answerHere(() => ({ loadingMore: true, loadMoreError: null }));
    try {
      const page = await fetchPage(cursor, requests.current.signal);
      answerHere(({ items }) => {
        const shown = new Set(items.map((row) => row.id));
        const added = page.items.filter((row) => !shown.has(row.id));
        return {
          loadingMore: false,
          items: [...items, ...added],
          nextCursor: page.next_cursor,
          offer: offerAfter(page),
          firstNewId: added[0]?.id,
        };
      });
    } catch (e) {
      answerHere(() => ({ loadingMore: false, loadMoreError: describe(e), offer: refused(e) ? "reload" : "more" }));
    }
  };

  // Loads the list again from the top. Its rows stay until the first page is
  // there; `status` says that they are from before. `change` puts in what the
  // API has just confirmed about a row, so that it shows at once, and also if
  // loading the list again fails. With `sentAt`, the tick at which the change was
  // sent, it does so only if the rows aren't from a load that started since: such
  // rows know better. A newer load that hasn't answered, or failed, knows nothing.
  const reload = (change?: (items: T[], listKey: string) => T[], sentAt = Infinity) =>
    setList((now) => ({
      ...start(now.key, now),
      items: change && now.itemsFrom < sentAt ? change(now.items, now.key) : now.items,
    }));

  return {
    items: list.items,
    status: list.status,
    loadError: list.loadError,
    loadingMore: list.loadingMore,
    loadMoreError: list.loadMoreError,
    offer: list.offer,
    // Whether the API has said that there are more rows after these.
    hasMore: list.nextCursor !== undefined,
    firstNewId: list.firstNewId,
    loadMore,
    reload,
  };
}
