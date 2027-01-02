// What happens when requests overlap, fail or answer late. What a reviewer sees
// of it is tested through a page that uses the hook (grants/Grants.paging.test.tsx).
import { act, renderHook } from "@testing-library/react";
import { StrictMode, useLayoutEffect } from "react";
import { beforeEach, describe, expect, it } from "vitest";
import { ApiError, type Page } from "../../api/client";
import { tick, usePagedList } from "./usePagedList";

interface Row {
  id: string;
  note?: string;
}

// Each request waits until the test answers it. None of them heeds its
// AbortSignal, so a late answer does arrive and the hook has to ignore it.
interface Request {
  cursor?: string;
  signal: AbortSignal;
  answer: (ids: (string | Row)[], next?: string) => Promise<void>;
  fail: (e?: Error) => Promise<void>;
}
let requests: Request[] = [];

const fetchPage = (cursor: string | undefined, signal: AbortSignal) =>
  new Promise<Page<Row>>((resolve, reject) => {
    requests.push({
      cursor,
      signal,
      answer: (rows, next_cursor) =>
        act(async () => resolve({ items: rows.map((r) => (typeof r === "string" ? { id: r } : r)), next_cursor })),
      fail: (e = new Error("no luck")) => act(async () => reject(e)),
    });
  });

const start = (wrapper?: typeof StrictMode) =>
  renderHook(({ key }) => usePagedList(fetchPage, key), { initialProps: { key: "a" }, wrapper });
type Hook = ReturnType<typeof start>["result"];
const ids = (result: Hook) => result.current.items.map((r) => r.id);
const more = (result: Hook) => act(async () => void result.current.loadMore());
const reload = (result: Hook, ...args: Parameters<Hook["current"]["reload"]>) =>
  act(async () => result.current.reload(...args));

describe("usePagedList", () => {
  beforeEach(() => {
    requests = [];
  });

  it("adds a page once, however many times it was asked for", async () => {
    const { result } = start();
    await requests[0].answer(["1"], "c1");
    await act(async () => {
      void result.current.loadMore();
      void result.current.loadMore();
      void result.current.loadMore();
    });
    await requests[1].answer(["2"], "c2");
    await requests[2].answer(["2"], "c2");
    await requests[3].fail();
    expect(ids(result)).toEqual(["1", "2"]);
    expect(result.current.loadMoreError).toBeNull();
    // Once the button says "Loading…", nothing more is sent.
    await more(result);
    await more(result);
    expect(requests.slice(4).map((r) => r.cursor)).toEqual(["c2"]);
  });

  it("shows a row that comes twice only once", async () => {
    const { result } = start();
    await requests[0].answer(["1", "2"], "c1");
    await more(result);
    await requests[1].answer(["2", "3"]);
    expect(ids(result)).toEqual(["1", "2", "3"]);
    expect(result.current.firstNewId).toBe("3");
  });

  it("is at the end when the rows that were left are gone", async () => {
    const { result } = start();
    await requests[0].answer(["1"], "c1");
    await more(result);
    await requests[1].answer([]);
    expect(ids(result)).toEqual(["1"]);
    expect(result.current.hasMore).toBe(false);
    expect(result.current.offer).toBeNull();
  });

  it("never shows one list's rows under another's key", async () => {
    const seen: [string, string[]][] = [];
    const { rerender } = renderHook(
      ({ key }) => {
        const list = usePagedList(fetchPage, key);
        useLayoutEffect(() => void seen.push([key, list.items.map((r) => r.id)]));
      },
      { initialProps: { key: "a" } },
    );
    await requests[0].answer(["a1"]);
    rerender({ key: "b" });
    await requests[1].answer(["b1"]);
    expect(seen).toEqual([["a", []], ["a", ["a1"]], ["b", []], ["b", ["b1"]]]);
  });

  describe("takes going to another list and back for a new load, and ignores the answers to the old one", () => {
    it("when they come before the new one's", async () => {
      const { result, rerender } = start();
      rerender({ key: "b" });
      rerender({ key: "a" });
      expect(requests.map((r) => r.signal.aborted)).toEqual([true, true, false]);
      await requests[0].answer(["old"], "c1");
      await requests[1].answer(["b1"]);
      expect(result.current).toMatchObject({ status: "loading", items: [] });
      await requests[2].answer(["new"]);
      expect(ids(result)).toEqual(["new"]);
    });

    it("when they come after it", async () => {
      const { result, rerender } = start();
      rerender({ key: "b" });
      rerender({ key: "a" });
      await requests[2].answer(["new"]);
      await requests[0].answer(["old"], "c1");
      expect(ids(result)).toEqual(["new"]);
      expect(result.current.hasMore).toBe(false);
    });

    it("when it is a later page, and both stand at the same cursor", async () => {
      const { result, rerender } = start();
      await requests[0].answer(["1"], "c1");
      await more(result);
      rerender({ key: "b" });
      rerender({ key: "a" });
      expect(ids(result)).toEqual([]);
      await requests[3].answer(["1"], "c1");
      await requests[1].answer(["2", "gone"], "c2");
      expect(ids(result)).toEqual(["1"]);
      await more(result);
      expect(requests[4].cursor).toBe("c1");
      await requests[4].answer(["2"]);
      expect(ids(result)).toEqual(["1", "2"]);
    });
  });

  it("ignores the answer to an earlier load of the same list", async () => {
    const { result } = start();
    await reload(result);
    await requests[0].answer(["old"]);
    expect(result.current).toMatchObject({ status: "loading", items: [] });
    await requests[1].answer(["new"]);
    expect(ids(result)).toEqual(["new"]);
  });

  it("drops the failure of a request that is no longer wanted", async () => {
    const { result, rerender } = start();
    await requests[0].answer(["a1"], "c1");
    await more(result);
    rerender({ key: "b" });
    rerender({ key: "c" });
    await requests[3].answer(["c1"], "d1");
    await requests[1].fail();
    await requests[2].fail();
    expect(result.current).toMatchObject({ status: "loaded", loadError: null, loadMoreError: null, offer: "more" });
  });

  it("keeps the rows while it loads again, but doesn't add to them", async () => {
    const { result } = start();
    await requests[0].answer(["1"], "c1");
    await more(result);
    await reload(result);
    expect(ids(result)).toEqual(["1"]);
    expect(result.current).toMatchObject({ status: "loading", loadingMore: false, offer: "more" });
    await more(result);
    expect(requests).toHaveLength(3);
    await requests[1].answer(["2"], "c2");
    expect(ids(result)).toEqual(["1"]);

    await requests[2].answer(["0", "1"], "d1");
    expect(ids(result)).toEqual(["0", "1"]);
    expect(result.current.status).toBe("loaded");
  });

  it("puts in what is confirmed at once, and keeps it if loading again fails", async () => {
    const { result } = start();
    await requests[0].answer(["1", "2"], "c1");
    const keys: string[] = [];
    await reload(result, (rows, key) => {
      keys.push(key);
      return rows.map((r) => (r.id === "2" ? { ...r, note: "changed" } : r));
    });
    const changed = [{ id: "1" }, { id: "2", note: "changed" }];
    expect(keys).toContain("a");
    expect(result.current.items).toEqual(changed);
    await requests[1].fail();
    expect(result.current).toMatchObject({ status: "failed", loadError: "Error: no luck", offer: "reload", hasMore: false });
    expect(result.current.items).toEqual(changed);
    // The rows are of an earlier load, so no page is added to them.
    await more(result);
    expect(requests).toHaveLength(2);
  });

  it("puts in a late answer only if the rows aren't from a newer load", async () => {
    const { result } = start();
    await requests[0].answer(["1"]);
    const sentAt = tick();
    const add = (rows: Row[]) => [...rows, { id: "late" }];

    // A newer load that failed says nothing about the rows.
    await reload(result);
    await requests[1].fail();
    await reload(result, add, sentAt);
    expect(ids(result)).toEqual(["1", "late"]);

    // One that has answered does, and still does after another has failed.
    await requests[2].answer(["1"]);
    await reload(result);
    await requests[3].fail();
    await reload(result, add, sentAt);
    expect(ids(result)).toEqual(["1"]);
  });

  it("doesn't send a refused cursor again", async () => {
    const { result } = start();
    await requests[0].answer(["1"], "c1");
    await more(result);
    await requests[1].fail(new ApiError(400, "invalid cursor"));
    expect(result.current).toMatchObject({ loadMoreError: "invalid cursor", offer: "reload", hasMore: true });
    await more(result);
    expect(requests).toHaveLength(2);
  });

  it("forgets the errors when it loads again", async () => {
    const { result } = start();
    await requests[0].answer(["1"], "c1");
    await more(result);
    await requests[1].fail();
    expect(result.current).toMatchObject({ loadMoreError: "Error: no luck", offer: "more" });
    await reload(result);
    expect(result.current.loadMoreError).toBeNull();
    await requests[2].fail();
    await reload(result);
    expect(result.current.loadError).toBeNull();
  });

  it("isn't put off by StrictMode, which starts each effect twice", async () => {
    const { result } = start(StrictMode);
    expect(requests.map((r) => r.signal.aborted)).toEqual([true, false]);
    await requests[0].fail();
    expect(result.current.status).toBe("loading");
    await requests[1].answer(["1"]);
    expect(ids(result)).toEqual(["1"]);
  });
});
