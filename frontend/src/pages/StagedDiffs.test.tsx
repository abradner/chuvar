import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { StagedDiffsPage } from "./StagedDiffs";
import { api, ApiError } from "../api/client";
import type { Fact, StagedDiff, Summaries } from "../api/client";

vi.mock("../api/client", async () => {
  const actual = await vi.importActual<typeof import("../api/client")>("../api/client");
  return {
    ...actual,
    api: {
      listStagedDiffs: vi.fn(),
      approveStagedDiff: vi.fn(),
      approveStagedDiffs: vi.fn(),
      rejectStagedDiff: vi.fn(),
      getFact: vi.fn(),
      getSummaries: vi.fn(),
      webauthnAssertBegin: vi.fn(),
    },
  };
});

const sampleDiff: StagedDiff = {
  id: "diff-1",
  subject: "agent-a",
  content: "user prefers flat whites",
  proposed_scopes: ["preferences.coffee"],
  status: "pending",
  dedupe_verdict: "novel",
  created_at: "2026-07-23T00:00:00Z",
};

const sampleTargetFact: Fact = {
  id: "fact-1",
  content: "user prefers oat milk lattes",
  scopes: ["preferences.coffee"],
  created_at: "2026-07-20T00:00:00Z",
  valid_at: "2026-07-20T00:00:00Z",
};

describe("StagedDiffsPage", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    // Approve prompts for the TOTP second factor via window.prompt — see
    // Grants.test.tsx's identical setup for why.
    vi.spyOn(window, "prompt").mockReturnValue("123456");
    vi.mocked(api.getSummaries).mockResolvedValue({ written: true, facts_without: 0 });
  });

  it("says before the approval that a fact will have no summary", async () => {
    vi.mocked(api.listStagedDiffs).mockResolvedValue([sampleDiff]);
    vi.mocked(api.getSummaries).mockResolvedValue({ written: false, facts_without: 12 });

    render(<StagedDiffsPage />);

    expect(await screen.findByText(/This fact will have no summary: callers at “summary” depth can’t find it/)).toBeInTheDocument();
    expect(screen.getByText(/Approved facts without a summary: 12/)).toBeInTheDocument();
  });

  it("says nothing about summaries when they are written", async () => {
    vi.mocked(api.listStagedDiffs).mockResolvedValue([sampleDiff]);

    render(<StagedDiffsPage />);

    await screen.findByText("user prefers flat whites");
    await waitFor(() => expect(screen.queryByText(/summary/)).not.toBeInTheDocument());
  });

  it("does not hide that it could not find out about summaries", async () => {
    vi.mocked(api.listStagedDiffs).mockResolvedValue([sampleDiff]);
    vi.mocked(api.getSummaries).mockRejectedValue(new ApiError(500, "no"));

    render(<StagedDiffsPage />);

    expect(await screen.findByText(/Not known whether this fact will have a summary/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Approve" })).toBeEnabled();
  });

  describe("the number of facts without a summary", () => {
    const two: StagedDiff[] = [sampleDiff, { ...sampleDiff, id: "diff-2", content: "user likes tea" }];
    const without = (n: number): Summaries => ({ written: false, facts_without: n });
    const shown = (n: number) => screen.findByText(new RegExp(`Approved facts without a summary: ${n}\\.`));
    const approveOne = () => userEvent.click(screen.getAllByRole("button", { name: "Approve" })[0]);
    const approveBoth = async () => {
      for (const box of screen.getAllByRole("checkbox", { name: "Select" })) await userEvent.click(box);
      await userEvent.click(screen.getByRole("button", { name: "Approve selected (2)" }));
    };

    beforeEach(() => {
      vi.mocked(api.listStagedDiffs).mockResolvedValue(two);
      vi.mocked(api.getSummaries).mockResolvedValueOnce(without(12));
    });

    it.each([
      ["one approval", approveOne, 13],
      ["approving several", approveBoth, 14],
    ])("is asked for again after %s", async (_, approve, after) => {
      vi.mocked(api.approveStagedDiff).mockResolvedValue(undefined);
      vi.mocked(api.approveStagedDiffs).mockResolvedValue(undefined);
      vi.mocked(api.getSummaries).mockResolvedValueOnce(without(after));
      render(<StagedDiffsPage />);
      await shown(12);
      await approve();
      await shown(after);
      expect(api.getSummaries).toHaveBeenCalledTimes(2);
    });

    it.each([
      ["one approval", approveOne],
      ["approving several", approveBoth],
    ])("is not asked for again when %s fails", async (_, approve) => {
      vi.mocked(api.approveStagedDiff).mockRejectedValue(new ApiError(500, "could not approve"));
      vi.mocked(api.approveStagedDiffs).mockRejectedValue(new ApiError(500, "could not approve"));
      render(<StagedDiffsPage />);
      await shown(12);
      await approve();
      await screen.findByText("could not approve");
      await shown(12);
      expect(api.getSummaries).toHaveBeenCalledTimes(1);
    });

    it.each([
      ["an answer", without(13)],
      ["an error", new ApiError(500, "no")],
    ])("stays the latest when %s to an older request comes last", async (_, answer) => {
      let end = () => {};
      const older = new Promise<Summaries>((resolve, reject) => {
        end = () => (answer instanceof ApiError ? reject(answer) : resolve(answer));
      });
      vi.mocked(api.approveStagedDiff).mockResolvedValue(undefined);
      vi.mocked(api.getSummaries).mockReturnValueOnce(older).mockResolvedValueOnce(without(14));
      render(<StagedDiffsPage />);
      await shown(12);
      await approveOne();
      await waitFor(() => expect(screen.queryByText("user prefers flat whites")).not.toBeInTheDocument());
      await waitFor(() => expect(screen.getByRole("button", { name: "Approve" })).toBeEnabled());
      await approveOne();
      await shown(14);
      await act(async () => end());
      await shown(14);
    });
  });

  it("renders pending diffs with their dedupe verdict and proposer", async () => {
    vi.mocked(api.listStagedDiffs).mockResolvedValue([sampleDiff]);

    render(<StagedDiffsPage />);

    expect(await screen.findByText("user prefers flat whites")).toBeInTheDocument();
    expect(screen.getByText("Novel")).toBeInTheDocument();
    expect(screen.getByText("preferences.coffee")).toBeInTheDocument();
    expect(screen.getByText("from agent-a")).toBeInTheDocument();
  });

  it("shows an empty state when nothing is pending", async () => {
    vi.mocked(api.listStagedDiffs).mockResolvedValue([]);

    render(<StagedDiffsPage />);

    expect(await screen.findByText("Nothing waiting for review.")).toBeInTheDocument();
  });

  it("removes a diff from the list after approving it", async () => {
    vi.mocked(api.listStagedDiffs).mockResolvedValue([sampleDiff]);
    vi.mocked(api.approveStagedDiff).mockResolvedValue(undefined);

    render(<StagedDiffsPage />);
    await screen.findByText("user prefers flat whites");

    await userEvent.click(screen.getByRole("button", { name: "Approve" }));

    await waitFor(() => {
      expect(screen.queryByText("user prefers flat whites")).not.toBeInTheDocument();
    });
    // decided_by is no longer a client-supplied argument — it's derived
    // server-side from the authenticated reviewer token (see internal/api's
    // package comment).
    expect(api.approveStagedDiff).toHaveBeenCalledWith("diff-1", { totpCode: "123456" });
  });

  it("approves with a passkey assertion when the prompt is left blank and the browser supports WebAuthn", async () => {
    vi.mocked(api.listStagedDiffs).mockResolvedValue([sampleDiff]);
    vi.mocked(api.approveStagedDiff).mockResolvedValue(undefined);
    vi.mocked(window.prompt).mockReturnValue("");
    // jsdom implements neither the Credential Management nor WebAuthn APIs —
    // stub the boundary so promptSecondFactor's real passkey branch runs.
    Object.defineProperty(window, "PublicKeyCredential", {
      value: function PublicKeyCredential() {},
      writable: true,
      configurable: true,
    });
    Object.defineProperty(navigator, "credentials", {
      value: {
        get: vi.fn().mockResolvedValue({
          id: "cred-1",
          rawId: new Uint8Array([1]).buffer,
          type: "public-key",
          response: {
            clientDataJSON: new Uint8Array([2]).buffer,
            authenticatorData: new Uint8Array([3]).buffer,
            signature: new Uint8Array([4]).buffer,
          },
        }),
      },
      writable: true,
      configurable: true,
    });
    vi.mocked(api.webauthnAssertBegin).mockResolvedValue({
      publicKey: { challenge: "AAAA" },
    });

    render(<StagedDiffsPage />);
    await screen.findByText("user prefers flat whites");
    await userEvent.click(screen.getByRole("button", { name: "Approve" }));

    await waitFor(() => {
      expect(api.approveStagedDiff).toHaveBeenCalledWith("diff-1", { webauthnAssertion: expect.any(String) });
    });

    Reflect.deleteProperty(window, "PublicKeyCredential");
    Reflect.deleteProperty(navigator, "credentials");
  });

  it("does not approve a diff when the TOTP prompt is cancelled", async () => {
    vi.mocked(api.listStagedDiffs).mockResolvedValue([sampleDiff]);
    // window.prompt is already spied in beforeEach — re-spying here (rather
    // than adjusting the existing spy's return value) would stack a second
    // spy on top of it. Found in review.
    vi.mocked(window.prompt).mockReturnValue(null);

    render(<StagedDiffsPage />);
    await screen.findByText("user prefers flat whites");

    await userEvent.click(screen.getByRole("button", { name: "Approve" }));

    expect(api.approveStagedDiff).not.toHaveBeenCalled();
    expect(api.getSummaries).toHaveBeenCalledTimes(1); // nothing was approved, so nothing is counted again
  });

  it("shows the target fact's current content for a diff that supersedes one, and blocks approval until it loads", async () => {
    const diffWithTarget: StagedDiff = { ...sampleDiff, target_fact_id: "fact-1" };
    vi.mocked(api.listStagedDiffs).mockResolvedValue([diffWithTarget]);
    let resolveGetFact: (f: Fact) => void = () => {};
    vi.mocked(api.getFact).mockReturnValue(
      new Promise((resolve) => {
        resolveGetFact = resolve;
      }),
    );

    render(<StagedDiffsPage />);
    await screen.findByText("user prefers flat whites");

    expect(screen.getByText("This replaces an existing fact:")).toBeInTheDocument();
    // findByText (not getByText): the target-fact fetch effect runs in a
    // follow-up render after the diffs list itself commits, so this text isn't
    // guaranteed to be in the DOM the instant the assertion above returns.
    expect(await screen.findByText("Loading target fact…")).toBeInTheDocument();
    // The whole point: a target that hasn't resolved yet must not be approvable —
    // approving blind on an unconfirmed replacement is the exact risk this UI
    // exists to prevent.
    expect(screen.getByRole("button", { name: "Approve" })).toBeDisabled();

    resolveGetFact(sampleTargetFact);

    await waitFor(() => {
      expect(screen.getByText("user prefers oat milk lattes")).toBeInTheDocument();
    });
    expect(screen.getByRole("button", { name: "Approve" })).not.toBeDisabled();
  });

  describe("approving several at once", () => {
    const named = (n: number): StagedDiff => ({ ...sampleDiff, id: `diff-${n}`, content: `proposal ${n}` });
    const boxes = () => screen.getAllByRole("checkbox", { name: "Select" });
    const approveButton = () => screen.getByRole("button", { name: /^Approve selected/ });

    it("approves only the ticked ones, with one code", async () => {
      vi.mocked(api.listStagedDiffs).mockResolvedValue([named(1), named(2), named(3)]);
      vi.mocked(api.approveStagedDiffs).mockResolvedValue(undefined);
      render(<StagedDiffsPage />);
      await screen.findByText("proposal 1");
      expect(approveButton()).toBeDisabled();

      await userEvent.click(boxes()[0]);
      await userEvent.click(boxes()[1]);
      await userEvent.click(boxes()[1]);
      await userEvent.click(boxes()[2]);
      await userEvent.click(screen.getByRole("button", { name: "Approve selected (2)" }));

      await waitFor(() => expect(screen.queryByText("proposal 1")).not.toBeInTheDocument());
      expect(screen.getByText("proposal 2")).toBeInTheDocument();
      expect(api.approveStagedDiffs).toHaveBeenCalledExactlyOnceWith(["diff-1", "diff-3"], { totpCode: "123456" });
      expect(window.prompt).toHaveBeenCalledExactlyOnceWith(expect.stringContaining("approve 2 proposals"));
      expect(api.approveStagedDiff).not.toHaveBeenCalled();
    });

    it("marks the one that stood in the way, and keeps the others ticked", async () => {
      vi.mocked(api.listStagedDiffs).mockResolvedValue([named(1), named(2), named(3)]);
      vi.mocked(api.approveStagedDiffs).mockRejectedValueOnce(new ApiError(409, "could not approve: it has been decided already", "diff-2"));
      vi.mocked(api.approveStagedDiffs).mockResolvedValueOnce(undefined);
      render(<StagedDiffsPage />);
      await screen.findByText("proposal 1");
      for (const box of boxes()) await userEvent.click(box);
      await userEvent.click(approveButton());

      const why = await screen.findByText("could not approve: it has been decided already");
      expect(why.closest("li")).toHaveTextContent("proposal 2");
      expect(screen.getByText(/Nothing was approved/)).toBeInTheDocument();
      expect(boxes().map((b) => (b as HTMLInputElement).checked)).toEqual([true, false, true]);

      await userEvent.click(approveButton());
      await waitFor(() => expect(screen.queryByText("proposal 1")).not.toBeInTheDocument());
      expect(api.approveStagedDiffs).toHaveBeenLastCalledWith(["diff-1", "diff-3"], { totpCode: "123456" });
    });

    it("says for each box which proposal it is", async () => {
      vi.mocked(api.listStagedDiffs).mockResolvedValue([named(1), named(2)]);
      render(<StagedDiffsPage />);
      await screen.findByText("proposal 1");
      expect(boxes()[1]).toHaveAccessibleDescription("proposal 2");
    });

    it("keeps everything, ticks included, when it fails for another reason", async () => {
      vi.mocked(api.listStagedDiffs).mockResolvedValue([named(1), named(2)]);
      vi.mocked(api.approveStagedDiffs).mockRejectedValue(new ApiError(500, "could not approve"));
      render(<StagedDiffsPage />);
      await screen.findByText("proposal 1");
      for (const box of boxes()) await userEvent.click(box);
      await userEvent.click(approveButton());

      expect(await screen.findByText("could not approve")).toBeInTheDocument();
      expect(screen.getByText("proposal 1")).toBeInTheDocument();
      for (const box of boxes()) expect(box).toBeChecked();
    });

    it("does nothing when the prompt is cancelled", async () => {
      vi.mocked(api.listStagedDiffs).mockResolvedValue([named(1), named(2)]);
      vi.mocked(window.prompt).mockReturnValue(null);
      render(<StagedDiffsPage />);
      await screen.findByText("proposal 1");
      await userEvent.click(boxes()[0]);
      await userEvent.click(approveButton());
      expect(api.approveStagedDiffs).not.toHaveBeenCalled();
      expect(approveButton()).toBeEnabled();
    });

    it("forgets the tick of a proposal that was rejected", async () => {
      vi.mocked(api.listStagedDiffs).mockResolvedValue([named(1), named(2), named(3)]);
      vi.mocked(api.rejectStagedDiff).mockResolvedValue(undefined);
      render(<StagedDiffsPage />);
      await screen.findByText("proposal 1");
      await userEvent.click(boxes()[0]);
      await userEvent.click(boxes()[1]);
      await userEvent.click(screen.getAllByRole("button", { name: "Reject" })[0]);
      expect(await screen.findByRole("button", { name: "Approve selected (1)" })).toBeEnabled();
    });

    it("can't tick one whose target can't be shown", async () => {
      vi.mocked(api.listStagedDiffs).mockResolvedValue([named(1), { ...named(2), target_fact_id: "fact-1" }]);
      vi.mocked(api.getFact).mockRejectedValue(new ApiError(404, "fact not found"));
      render(<StagedDiffsPage />);
      await screen.findByText(/Could not load target fact/);
      expect(boxes()[0]).toBeEnabled();
      expect(boxes()[1]).toBeDisabled();
    });

    it("stops at 20", async () => {
      vi.mocked(api.listStagedDiffs).mockResolvedValue(Array.from({ length: 21 }, (_, i) => named(i + 1)));
      render(<StagedDiffsPage />);
      await screen.findByText("proposal 1");
      for (const box of boxes().slice(0, 20)) await userEvent.click(box);
      expect(boxes()[20]).toBeDisabled();
      expect(screen.getByText("At most 20 at once.")).toBeInTheDocument();
      await userEvent.click(boxes()[0]);
      expect(boxes()[20]).toBeEnabled();
    });
  });
});
