// What the page shows of a list that is longer than a page, that changes
// elsewhere, and that can't always be loaded. Runs against a stand-in for the
// API with the real one's contract: newest first, a cursor that only goes
// towards older grants, and an answer that is as old as the moment the request
// was handled.
import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { GrantsPage } from "./Grants";
import { api, ApiError } from "../../api/client";
import type { Grant, GrantRequest, Page } from "../../api/client";

vi.mock("../../api/client", async () => {
  const actual = await vi.importActual<typeof import("../../api/client")>("../../api/client");
  return {
    ...actual,
    api: {
      listGrants: vi.fn(),
      listGrantRequests: vi.fn(),
      createGrant: vi.fn(),
      revokeGrant: vi.fn(),
      renewGrant: vi.fn(),
      approveGrantRequest: vi.fn(),
      denyGrantRequest: vi.fn(),
      webauthnAssertBegin: vi.fn(),
    },
  };
});

const PAGE_SIZE = 2;
let db: Grant[] = [];

const grant = (n: number, subject = "agent-a"): Grant => ({
  id: `${subject}-${n}`,
  subject,
  scopes: [`${subject}.s${n}`],
  depth: "facts",
  active: true,
  created_at: new Date(Date.UTC(2026, 0, 1, 0, 0, n)).toISOString(),
});

const request: GrantRequest = {
  id: "req-1",
  subject: "b",
  requested_scopes: ["b.s1"],
  depth: "facts",
  justification: "",
  status: "pending",
  created_at: "2026-07-26T00:00:00Z",
};

function serve(subject: string, cursor?: string): Page<Grant> {
  const rows = db
    .filter((g) => g.subject === subject && (!cursor || g.created_at < cursor))
    .sort((a, b) => (a.created_at < b.created_at ? 1 : -1));
  const items = rows.slice(0, PAGE_SIZE).map((g) => ({ ...g }));
  return { items, next_cursor: rows.length > PAGE_SIZE ? items[items.length - 1].created_at : undefined };
}

const revokeInDb = (id: string) => {
  db = db.map((g) => (g.id === id ? { ...g, active: false, revoked_at: "2026-08-01T00:00:00Z" } : g));
};

// The API answers at once...
const answerAtOnce = () => vi.mocked(api.listGrants).mockImplementation(async (s, c) => serve(s, c));
const couldNotList = new ApiError(500, "could not list grants");
const failToList = () => vi.mocked(api.listGrants).mockRejectedValue(couldNotList);

// ...or when the test says so. It doesn't heed the AbortSignal, so that late answers do arrive.
interface Call {
  subject: string;
  cursor?: string;
  answer: () => Promise<void>;
  fail: () => Promise<void>;
}
let calls: Call[] = [];
const answerWhenTold = () =>
  vi.mocked(api.listGrants).mockImplementation(
    (subject, cursor) =>
      new Promise((resolve, reject) => {
        const handled = serve(subject, cursor);
        calls.push({
          subject,
          cursor,
          answer: () => act(async () => resolve(handled)),
          fail: () => act(async () => reject(couldNotList)),
        });
      }),
  );

// A click, and everything that follows from it without waiting for the test: the
// change, the effect that loads the list again, and its answer.
const click = async (element: HTMLElement) => {
  await userEvent.click(element);
  for (let i = 0; i < 3; i++) await act(() => new Promise<void>((resolve) => setTimeout(resolve)));
};

const rows = () => [...document.querySelectorAll(".grant-list > li")].map((li) => li.textContent);
const row = (n: number) => within(screen.getByText(`agent-a.s${n}`).closest("li")!);
const status = () => screen.getByRole("status").textContent;
const button = (name: string) => screen.getByRole("button", { name });
const noButton = (name: string) => expect(screen.queryByRole("button", { name })).not.toBeInTheDocument();

describe("GrantsPage with a list that is long, changing or failing", () => {
  beforeEach(() => {
    vi.resetAllMocks();
    calls = [];
    db = [];
    vi.mocked(api.listGrantRequests).mockResolvedValue([]);
    vi.mocked(api.revokeGrant).mockImplementation(async (id) => revokeInDb(id));
    vi.spyOn(window, "prompt").mockReturnValue("123456");
  });

  describe("loading more", () => {
    it("says that there are older grants, and gets to the last one", async () => {
      db = [grant(1), grant(2), grant(3)];
      answerAtOnce();
      render(<GrantsPage />);
      await screen.findByText("agent-a.s3");
      expect(status()).toBe("2 grants loaded. There are older ones.");

      await click(button("Load more"));

      expect(rows()).toHaveLength(3);
      expect(status()).toBe("3 grants loaded. There are no older ones.");
      noButton("Load more");
    });

    it("doesn't claim to show every grant, because a newer one may have been made elsewhere", async () => {
      db = [grant(1), grant(2), grant(3)];
      answerAtOnce();
      render(<GrantsPage />);
      await screen.findByText("agent-a.s3");
      db.push(grant(4));
      await click(button("Load more"));
      expect(rows()).toHaveLength(3);
      expect(status()).not.toMatch(/all|newest|every/i);
    });

    it("says so when it fails, keeps what is shown, and can try again", async () => {
      db = [grant(1), grant(2), grant(3)];
      answerAtOnce();
      render(<GrantsPage />);
      await screen.findByText("agent-a.s3");
      vi.mocked(api.listGrants).mockRejectedValueOnce(couldNotList);

      await click(button("Load more"));
      expect(screen.getByRole("alert")).toHaveTextContent("Could not load more: could not list grants");
      expect(rows()).toHaveLength(2);
      expect(status()).toBe("2 grants loaded. There are older ones.");

      await click(button("Load more"));
      expect(rows()).toHaveLength(3);
      expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    });

    it("offers to start again when the API refuses to go on from here", async () => {
      db = [grant(1), grant(2), grant(3)];
      answerAtOnce();
      render(<GrantsPage />);
      await screen.findByText("agent-a.s3");
      vi.mocked(api.listGrants).mockRejectedValueOnce(new ApiError(400, "invalid cursor"));
      await click(button("Load more"));
      expect(screen.getByRole("alert")).toHaveTextContent("invalid cursor");
      noButton("Load more");

      await click(button("Reload from the top"));
      expect(vi.mocked(api.listGrants).mock.lastCall?.[1]).toBeUndefined();
      expect(screen.queryByRole("alert")).not.toBeInTheDocument();
      await click(button("Load more"));
      expect(rows()).toHaveLength(3);
    });

    it("moves the keyboard focus to the first new grant", async () => {
      db = [grant(1), grant(2), grant(3), grant(4)];
      answerAtOnce();
      render(<GrantsPage />);
      await screen.findByText("agent-a.s4");
      button("Load more").focus();
      await userEvent.keyboard("{Enter}");
      expect((await screen.findByText("agent-a.s2")).closest("li")).toHaveFocus();
    });

    it("leaves the focus alone when the reviewer has moved on", async () => {
      db = [grant(1), grant(2), grant(3)];
      answerWhenTold();
      render(<GrantsPage />);
      await calls[0].answer();
      await click(button("Load more"));
      // A disabled button would lose the focus in a browser (jsdom keeps it there).
      expect(button("Loading…")).toBeEnabled();
      expect(button("Loading…")).toHaveAttribute("aria-disabled", "true");
      await click(screen.getByLabelText(/TTL/));
      await calls[1].answer();
      expect(rows()).toHaveLength(3);
      expect(screen.getByLabelText(/TTL/)).toHaveFocus();
    });
  });

  describe("changing the subject", () => {
    it("takes the other subject's grants away at once", async () => {
      db = [grant(1), grant(2), grant(3), grant(1, "b")];
      answerWhenTold();
      render(<GrantsPage />);
      await calls[0].answer();
      const field = screen.getByLabelText("Subject");
      await userEvent.clear(field);
      await userEvent.type(field, "b");
      expect(rows()).toEqual([]);
      expect(status()).toBe("Loading grants…");
      noButton("Load more");

      await calls[calls.length - 1].answer();
      expect(rows()).toHaveLength(1);
      expect(rows()[0]).toContain("b.s1");
    });

    it("starts over when coming back to a subject, and ignores what was asked before", async () => {
      db = [grant(1), grant(2), grant(3)];
      answerWhenTold();
      render(<GrantsPage />);
      await calls[0].answer();
      await click(button("Load more"));
      const oldPage = calls[1];
      // Elsewhere, 3 is revoked and 4 is made.
      revokeInDb("agent-a-3");
      db.push(grant(4));

      const field = screen.getByLabelText("Subject");
      await userEvent.type(field, "x");
      await userEvent.type(field, "{Backspace}");
      expect(rows()).toEqual([]);
      await oldPage.answer();
      expect(rows()).toEqual([]);

      const reload = calls[calls.length - 1];
      expect([reload.subject, reload.cursor]).toEqual(["agent-a", undefined]);
      await reload.answer();
      expect(rows()).toHaveLength(2);
      expect(row(3).queryByRole("button", { name: "Revoke" })).toBeNull();
      expect(row(3).getByText(/revoked/)).toBeInTheDocument();
      // And the list grows from there.
      await click(button("Load more"));
      await calls[calls.length - 1].answer();
      expect(rows()).toHaveLength(4);
      expect(row(3).getByText(/revoked/)).toBeInTheDocument();
    });

    it("shows no grants, and calls nothing empty, when the new subject's can't be loaded", async () => {
      db = [grant(1)];
      answerAtOnce();
      render(<GrantsPage />);
      await screen.findByText("agent-a.s1");
      failToList();
      await userEvent.type(screen.getByLabelText("Subject"), "b");
      expect(await screen.findByText("could not list grants")).toBeInTheDocument();
      expect(rows()).toEqual([]);
    });
  });

  describe("after a change", () => {
    it("shows a revocation at once, and offers nothing until the list is there again", async () => {
      db = [grant(1), grant(2), grant(3)];
      answerWhenTold();
      render(<GrantsPage />);
      await calls[0].answer();
      await click(row(3).getByRole("button", { name: "Revoke" }));

      expect(row(3).getByText(/revoked/)).toBeInTheDocument();
      expect(status()).toBe("Loading grants…");
      expect(row(2).getByRole("button", { name: "Revoke" })).toBeDisabled();
      expect(row(2).getByRole("button", { name: "Renew" })).toBeDisabled();
      expect(button("Loading…")).toBeInTheDocument();
      noButton("Load more");

      await calls[1].answer();
      expect(row(3).getByText(/revoked/)).toBeInTheDocument();
      expect(row(2).getByRole("button", { name: "Revoke" })).toBeEnabled();
      expect(button("Load more")).toBeInTheDocument();
    });

    it("keeps showing a revocation when the list can't be loaded again", async () => {
      db = [grant(1), grant(2), grant(3)];
      answerAtOnce();
      render(<GrantsPage />);
      await screen.findByText("agent-a.s3");
      await click(button("Load more"));
      failToList();
      await click(row(1).getByRole("button", { name: "Revoke" }));

      expect(screen.getByText("could not list grants")).toBeInTheDocument();
      expect(rows()).toHaveLength(3);
      expect(row(1).getByText(/revoked/)).toBeInTheDocument();
      expect(status()).toBe("These grants were loaded earlier. Some may have changed since, or be missing.");
      // What is on the screen is of an earlier load, so it isn't continued.
      noButton("Load more");

      answerAtOnce();
      await click(button("Reload from the top"));
      expect(status()).toBe("2 grants loaded. There are older ones.");
      expect(screen.queryByText("could not list grants")).not.toBeInTheDocument();
    });

    it("shows a renewal, in its place, even if the list can't be loaded again", async () => {
      db = [grant(1), grant(2)];
      answerAtOnce();
      render(<GrantsPage />);
      await screen.findByText("agent-a.s2");
      failToList();
      const expires_at = "2099-01-01T00:00:00Z";
      vi.mocked(api.renewGrant).mockResolvedValue({ ...grant(1), expires_at });
      vi.mocked(window.prompt).mockReturnValueOnce("30");
      await click(row(1).getByRole("button", { name: "Renew" }));
      expect(rows()[1]).toContain(`expires ${new Date(expires_at).toLocaleString()}`);
      expect(rows()[0]).not.toContain("expires");
    });

    it("shows a new grant, and not an empty list, even if the list can't be loaded again", async () => {
      answerAtOnce();
      render(<GrantsPage />);
      await screen.findByText("No grants for this subject.");
      failToList();
      vi.mocked(api.createGrant).mockResolvedValue(grant(1));
      await userEvent.type(screen.getByLabelText(/Scopes/), "agent-a.s1");
      await click(button("Create grant"));
      expect(await screen.findByText("could not list grants")).toBeInTheDocument();
      expect(rows()).toHaveLength(1);
      expect(rows()[0]).toContain("agent-a.s1");
    });

    it("keeps an approved request's grant out of another subject's list", async () => {
      db = [grant(1)];
      answerAtOnce();
      vi.mocked(api.listGrantRequests).mockResolvedValueOnce([request]);
      vi.mocked(api.approveGrantRequest).mockResolvedValue(grant(1, "b"));
      render(<GrantsPage />);
      await screen.findByText("from b");
      failToList();
      await click(button("Approve"));
      expect(await screen.findByText("could not list grants")).toBeInTheDocument();
      expect(rows()).toHaveLength(1);
      expect(rows()[0]).toContain("agent-a.s1");
    });

    it("puts a grant made for one subject into no other's list", async () => {
      db = [grant(1, "agent-ab")];
      answerAtOnce();
      let created: (g: Grant) => void = () => {};
      vi.mocked(api.createGrant).mockReturnValue(new Promise((resolve) => (created = resolve)));
      render(<GrantsPage />);
      await userEvent.type(screen.getByLabelText(/Scopes/), "x");
      await click(button("Create grant"));
      await userEvent.type(screen.getByLabelText("Subject"), "b");
      failToList();
      await act(async () => created(grant(1)));
      expect(await screen.findByText("could not list grants")).toBeInTheDocument();
      expect(rows()).toHaveLength(1);
      expect(rows()[0]).toContain("agent-ab.s1");
    });

    it("locks only the grant or the request that is being changed", async () => {
      db = [grant(1), grant(2)];
      answerAtOnce();
      let renewed: (g: Grant) => void = () => {};
      vi.mocked(api.renewGrant).mockReturnValue(new Promise((resolve) => (renewed = resolve)));
      vi.mocked(api.listGrantRequests).mockResolvedValue([request]);
      vi.mocked(window.prompt).mockReturnValueOnce("30");
      render(<GrantsPage />);
      await screen.findByText("agent-a.s2");
      await screen.findByText("from b");
      await click(row(2).getByRole("button", { name: "Renew" }));
      for (const name of ["Renew", "Revoke"]) {
        expect(row(2).getByRole("button", { name })).toBeDisabled();
        expect(row(1).getByRole("button", { name })).toBeEnabled();
      }
      expect(button("Approve")).toBeEnabled();

      // Another change, from start to end, doesn't unlock it.
      await click(row(1).getByRole("button", { name: "Revoke" }));
      expect(row(1).getByText(/revoked/)).toBeInTheDocument();
      expect(row(2).getByRole("button", { name: "Renew" })).toBeDisabled();

      await act(async () => renewed(grant(2)));
      await waitFor(() => expect(row(2).getByRole("button", { name: "Renew" })).toBeEnabled());
    });

    it("can revoke a grant while the passkey dialog for something else is open", async () => {
      db = [grant(1), grant(2)];
      answerAtOnce();
      vi.mocked(api.listGrantRequests).mockResolvedValue([request]);
      vi.mocked(api.webauthnAssertBegin).mockResolvedValue({ publicKey: { challenge: "AAAA" } });
      vi.stubGlobal("PublicKeyCredential", class {});
      // Nobody answers it.
      const get = vi.fn(() => new Promise(() => {}));
      Object.defineProperty(navigator, "credentials", { configurable: true, value: { get } });
      try {
        vi.mocked(window.prompt).mockReturnValue("");
        render(<GrantsPage />);
        await screen.findByText("agent-a.s2");
        await screen.findByText("from b");
        await click(button("Approve"));
        expect(get).toHaveBeenCalled();
        expect(button("Approve")).toBeDisabled();

        await click(row(2).getByRole("button", { name: "Revoke" }));
        expect(api.revokeGrant).toHaveBeenCalledExactlyOnceWith("agent-a-2");
        expect(row(2).getByText(/revoked/)).toBeInTheDocument();
      } finally {
        vi.unstubAllGlobals();
        Reflect.deleteProperty(navigator, "credentials");
      }
    });
  });

  // The answer to a change can come after a list that was asked for later.
  describe("when a change is answered late", () => {
    it("doesn't add a new grant that a newer list already has", async () => {
      db = [grant(1)];
      answerAtOnce();
      let created: (g: Grant) => void = () => {};
      vi.mocked(api.createGrant).mockImplementation(() => {
        db.push(grant(2));
        return new Promise((resolve) => (created = resolve));
      });
      vi.mocked(api.listGrantRequests).mockResolvedValueOnce([{ ...request, subject: "agent-a" }]);
      vi.mocked(api.approveGrantRequest).mockImplementation(async () => {
        db.push(grant(3));
        return grant(3);
      });
      render(<GrantsPage />);
      await screen.findByText("from agent-a");
      await userEvent.type(screen.getByLabelText(/Scopes/), "x");
      await click(button("Create grant"));
      await click(button("Approve"));
      expect(screen.getByText("agent-a.s2")).toBeInTheDocument();
      // Revoked elsewhere, which the newer list says and the late answer doesn't know.
      revokeInDb("agent-a-2");
      await click(row(3).getByRole("button", { name: "Revoke" }));
      const before = rows();
      failToList();
      await act(async () => created(grant(2)));
      expect(await screen.findByText("could not list grants")).toBeInTheDocument();
      expect(rows()).toEqual(before);

      await userEvent.type(screen.getByLabelText("Subject"), "x");
      expect(await screen.findByText("could not list grants")).toBeInTheDocument();
      expect(rows()).toEqual([]);
    });

    it("doesn't add it twice either if the list was asked for first and answered with it", async () => {
      answerWhenTold();
      let created: (g: Grant) => void = () => {};
      vi.mocked(api.createGrant).mockReturnValue(new Promise((resolve) => (created = resolve)));
      db = [grant(1)];
      render(<GrantsPage />);
      await userEvent.type(screen.getByLabelText(/Scopes/), "x");
      await click(button("Create grant"));
      await calls[0].answer();
      await act(async () => created(grant(1)));
      expect(rows()).toHaveLength(1);
    });

    it.each(["Create grant", "Approve"])("leaves a newer list as it is, and loads it again (%s)", async (name) => {
      db = [grant(1)];
      answerWhenTold();
      let answered: (g: Grant) => void = () => {};
      const answer = new Promise<Grant>((resolve) => (answered = resolve));
      vi.mocked(api.createGrant).mockReturnValue(answer);
      vi.mocked(api.approveGrantRequest).mockReturnValue(answer);
      vi.mocked(api.listGrantRequests).mockResolvedValue([{ ...request, subject: "agent-a" }]);
      render(<GrantsPage />);
      await calls[0].answer();
      await userEvent.type(screen.getByLabelText(/Scopes/), "x");
      await click(button(name));
      await userEvent.type(screen.getByLabelText("Subject"), "x{Backspace}");
      await calls[calls.length - 1].answer();
      db.push(grant(2));
      await act(async () => answered(grant(2)));
      expect(rows()).toHaveLength(1);
      expect(status()).toBe("Loading grants…");
      await calls[calls.length - 1].answer();
      expect(rows()).toHaveLength(2);
    });

    it("shows a new grant if the newer list never came", async () => {
      db = [grant(1), grant(2)];
      answerAtOnce();
      let created: (g: Grant) => void = () => {};
      vi.mocked(api.createGrant).mockReturnValue(new Promise((resolve) => (created = resolve)));
      render(<GrantsPage />);
      await screen.findByText("agent-a.s2");
      await userEvent.type(screen.getByLabelText(/Scopes/), "x");
      await click(button("Create grant"));
      failToList();
      await click(row(2).getByRole("button", { name: "Revoke" }));
      expect(screen.getByText("could not list grants")).toBeInTheDocument();

      await act(async () => created(grant(3)));
      await waitFor(() => expect(status()).toMatch(/loaded earlier/));
      expect(rows()).toHaveLength(3);
      expect(rows()[0]).toContain("agent-a.s3");
      expect(row(2).getByText(/revoked/)).toBeInTheDocument();
    });

    it("shows a revocation although the newer list hasn't got to that grant", async () => {
      db = [grant(1), grant(2), grant(3), grant(4)];
      answerAtOnce();
      render(<GrantsPage />);
      await screen.findByText("agent-a.s4");
      await click(button("Load more"));
      let revoked: () => void = () => {};
      vi.mocked(api.revokeGrant).mockReturnValueOnce(new Promise((resolve) => (revoked = () => resolve(undefined))));
      await click(row(1).getByRole("button", { name: "Revoke" }));
      await click(row(4).getByRole("button", { name: "Revoke" }));
      expect(rows()).toHaveLength(2);

      failToList();
      await act(async () => revoked());
      await waitFor(() => expect(status()).toMatch(/loaded earlier/));
      // Where it belongs: below the newer ones.
      expect(rows()).toHaveLength(3);
      expect(rows()[2]).toContain("agent-a.s1");
      expect(row(1).getByText(/revoked/)).toBeInTheDocument();

      // Loading it again, and more of it, doesn't bring that grant twice.
      answerAtOnce();
      await click(button("Reload from the top"));
      expect(status()).toBe("2 grants loaded. There are older ones.");
      await click(button("Load more"));
      expect(rows()).toHaveLength(4);
    });

    it.each(["Renew", "Revoke"])("shows what came of it although no list has come since (%s)", async (name) => {
      db = [grant(1)];
      answerAtOnce();
      let answered: () => void = () => {};
      const expires_at = "2099-01-01T00:00:00Z";
      vi.mocked(api.renewGrant).mockReturnValue(
        new Promise((resolve) => (answered = () => resolve({ ...grant(1), expires_at }))),
      );
      if (name === "Revoke") {
        vi.mocked(api.revokeGrant).mockReturnValue(new Promise((resolve) => (answered = () => resolve(undefined))));
      }
      vi.mocked(window.prompt).mockReturnValueOnce("30");
      render(<GrantsPage />);
      await screen.findByText("agent-a.s1");
      await click(button(name));
      failToList();
      const field = screen.getByLabelText("Subject");
      await userEvent.type(field, "x{Backspace}");
      await waitFor(() => expect(status()).toBe(""));
      expect(rows()).toEqual([]);

      await act(async () => answered());
      await waitFor(() => expect(status()).toMatch(/loaded earlier/));
      expect(rows()).toHaveLength(1);
      expect(rows()[0]).toContain(name === "Revoke" ? "revoked" : `expires ${new Date(expires_at).toLocaleString()}`);

      // But under no other subject.
      await userEvent.type(field, "x");
      expect(rows()).toEqual([]);
    });

    it.each(["Renew", "Revoke"])("puts what came of it under no other subject (%s)", async (name) => {
      db = [grant(1), grant(1, "agent-ax")];
      answerAtOnce();
      let answered: () => void = () => {};
      vi.mocked(api.renewGrant).mockReturnValue(new Promise((resolve) => (answered = () => resolve(grant(1)))));
      if (name === "Revoke") {
        vi.mocked(api.revokeGrant).mockReturnValue(new Promise((resolve) => (answered = () => resolve(undefined))));
      }
      vi.mocked(window.prompt).mockReturnValueOnce("30");
      render(<GrantsPage />);
      await screen.findByText("agent-a.s1");
      await click(button(name));
      failToList();
      await userEvent.type(screen.getByLabelText("Subject"), "x");
      await act(async () => answered());
      expect(await screen.findByText("could not list grants")).toBeInTheDocument();
      expect(rows()).toEqual([]);
    });

    it("keeps showing each grant that was revoked here as revoked, whatever a list says", async () => {
      db = [grant(1), grant(2)];
      answerAtOnce();
      // The lists stay as they were before.
      vi.mocked(api.revokeGrant).mockResolvedValue(undefined);
      render(<GrantsPage />);
      await screen.findByText("agent-a.s2");
      for (const n of [2, 1]) await click(row(n).getByRole("button", { name: "Revoke" }));
      await waitFor(() => expect(status()).toMatch(/loaded\./));
      for (const n of [2, 1]) expect(row(n).getByText(/revoked/)).toBeInTheDocument();
    });

    it("keeps showing a grant as revoked that a list said was, when the list is gone", async () => {
      db = [grant(1)];
      answerAtOnce();
      let renewed: (g: Grant) => void = () => {};
      vi.mocked(api.renewGrant).mockReturnValue(new Promise((resolve) => (renewed = resolve)));
      vi.mocked(window.prompt).mockReturnValueOnce("30");
      render(<GrantsPage />);
      await screen.findByText("agent-a.s1");
      await click(button("Renew"));
      const thereAndBack = () => userEvent.type(screen.getByLabelText("Subject"), "x{Backspace}");
      // Elsewhere.
      revokeInDb("agent-a-1");
      await thereAndBack();
      expect(await screen.findByText(/revoked/)).toBeInTheDocument();
      failToList();
      await thereAndBack();
      await waitFor(() => expect(status()).toBe(""));
      expect(rows()).toEqual([]);

      await act(async () => renewed(grant(1)));
      await waitFor(() => expect(status()).toMatch(/loaded earlier/));
      expect(row(1).getByText(/revoked/)).toBeInTheDocument();
      expect(screen.queryByRole("button", { name: "Revoke" })).not.toBeInTheDocument();
    });

    it("doesn't put an older renewal over what a newer list says", async () => {
      db = [grant(1)];
      answerAtOnce();
      let renewed: (g: Grant) => void = () => {};
      vi.mocked(api.renewGrant).mockReturnValue(new Promise((resolve) => (renewed = resolve)));
      vi.mocked(window.prompt).mockReturnValueOnce("30");
      render(<GrantsPage />);
      await screen.findByText("agent-a.s1");
      await click(button("Renew"));
      // Renewed once more elsewhere, after this one.
      const [older, newer] = ["2098-01-01T00:00:00Z", "2099-01-01T00:00:00Z"];
      db = [{ ...grant(1), expires_at: newer }];
      await userEvent.type(screen.getByLabelText("Subject"), "x{Backspace}");
      await screen.findByText(/expires/);
      failToList();
      await act(async () => renewed({ ...grant(1), expires_at: older }));
      await waitFor(() => expect(status()).toMatch(/loaded earlier/));
      expect(rows()).toHaveLength(1);
      expect(rows()[0]).toContain(`expires ${new Date(newer).toLocaleString()}`);
    });

    it("keeps a grant revoked that is still being created when the list is gone", async () => {
      db = [];
      answerAtOnce();
      let created: (g: Grant) => void = () => {};
      vi.mocked(api.createGrant).mockImplementation(() => {
        db.push(grant(1));
        return new Promise((resolve) => (created = resolve));
      });
      render(<GrantsPage />);
      await screen.findByText("No grants for this subject.");
      await userEvent.type(screen.getByLabelText(/Scopes/), "x");
      await click(button("Create grant"));
      const thereAndBack = () => userEvent.type(screen.getByLabelText("Subject"), "x{Backspace}");
      await thereAndBack();
      await screen.findByText("agent-a.s1");
      await click(button("Revoke"));
      failToList();
      await thereAndBack();
      await waitFor(() => expect(rows()).toEqual([]));

      await act(async () => created(grant(1)));
      await waitFor(() => expect(status()).toMatch(/loaded earlier/));
      expect(row(1).getByText(/revoked/)).toBeInTheDocument();
      expect(screen.queryByRole("button", { name: "Revoke" })).not.toBeInTheDocument();
    });

    it("doesn't make a grant active again that a newer list says is revoked", async () => {
      db = [grant(1)];
      answerWhenTold();
      let renewed: (g: Grant) => void = () => {};
      vi.mocked(api.renewGrant).mockReturnValue(new Promise((resolve) => (renewed = resolve)));
      vi.mocked(window.prompt).mockReturnValueOnce("30");
      render(<GrantsPage />);
      await calls[0].answer();
      await click(row(1).getByRole("button", { name: "Renew" }));
      revokeInDb("agent-a-1");
      await userEvent.type(screen.getByLabelText("Subject"), "x{Backspace}");
      await calls[calls.length - 1].answer();
      expect(row(1).getByText(/revoked/)).toBeInTheDocument();

      await act(async () => renewed(grant(1)));
      expect(row(1).getByText(/revoked/)).toBeInTheDocument();
      await calls[calls.length - 1].fail();
      expect(row(1).getByText(/revoked/)).toBeInTheDocument();
    });

    it("shows a revocation even over a newer list, because it is final", async () => {
      db = [grant(1)];
      answerWhenTold();
      let revoked: () => void = () => {};
      vi.mocked(api.revokeGrant).mockReturnValue(new Promise((resolve) => (revoked = () => resolve(undefined))));
      render(<GrantsPage />);
      await calls[0].answer();
      await click(row(1).getByRole("button", { name: "Revoke" }));
      await userEvent.type(screen.getByLabelText("Subject"), "x{Backspace}");
      // Handled before the revocation was.
      await calls[calls.length - 1].answer();
      expect(row(1).getByText(/active/)).toBeInTheDocument();

      await act(async () => revoked());
      await calls[calls.length - 1].fail();
      expect(row(1).getByText(/revoked/)).toBeInTheDocument();
    });
  });

  describe("when a change fails", () => {
    const revokeThatFailsWith = async (e: unknown) => {
      db = [grant(1)];
      answerAtOnce();
      render(<GrantsPage />);
      await screen.findByText("agent-a.s1");
      // Revoked all the same, or by someone else before.
      revokeInDb("agent-a-1");
      vi.mocked(api.revokeGrant).mockRejectedValue(e);
      await click(button("Revoke"));
    };

    it.each([
      ["says that the grant isn't as shown", new ApiError(409, "could not revoke"), "agent-a: could not revoke"],
      ["has an error of its own", new ApiError(500, "no luck"), "agent-a: no luck"],
      ["doesn't answer", new DOMException("timed out", "TimeoutError"), /timed out/],
    ])("loads the list again if the API %s", async (_, error, message) => {
      await revokeThatFailsWith(error);
      expect(screen.getByText(message)).toBeInTheDocument();
      expect(row(1).getByText(/revoked/)).toBeInTheDocument();
    });

    it("loads the requests again too, if one has been decided elsewhere", async () => {
      answerAtOnce();
      vi.mocked(api.listGrantRequests).mockResolvedValueOnce([request]);
      vi.mocked(api.denyGrantRequest).mockRejectedValue(new ApiError(409, "could not deny"));
      render(<GrantsPage />);
      await screen.findByText("from b");
      await click(button("Deny"));
      expect(screen.getByText("could not deny")).toBeInTheDocument();
      expect(screen.queryByText("from b")).not.toBeInTheDocument();
    });

    it("leaves the list as it is if the API refused the change", async () => {
      await revokeThatFailsWith(new ApiError(403, "not allowed"));
      expect(screen.getByText("agent-a: not allowed")).toBeInTheDocument();
      expect(api.listGrants).toHaveBeenCalledTimes(1);
    });
  });

  it("calls the list empty only when the API has said so", async () => {
    answerWhenTold();
    render(<GrantsPage />);
    expect(status()).toBe("Loading grants…");
    expect(rows()).toEqual([]);
    await calls[0].fail();
    expect(screen.getByText("could not list grants")).toBeInTheDocument();
    expect(rows()).toEqual([]);

    await click(button("Reload from the top"));
    await calls[1].answer();
    expect(rows()).toEqual(["No grants for this subject."]);
  });
});
