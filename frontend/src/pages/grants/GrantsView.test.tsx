// Rendering only: props in, DOM out, so no vi.mock and no API (AGENTS.md §6,
// "UI component standard"). What the hook does is covered through the page, in
// Grants.test.tsx.
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { GrantsView, type GrantsViewProps } from "./GrantsView";

const noProps: GrantsViewProps = {
  subject: "agent-a",
  grants: [],
  list: {
    status: "loaded",
    loadError: null,
    hasMore: false,
    offer: null,
    loadingMore: false,
    loadMoreError: null,
    loadMore: vi.fn(),
  },
  requests: [],
  requestsLoadError: null,
  error: null,
  busyIds: [],
  grantsLocked: false,
  creating: false,
  isExpiringSoon: () => false,
  onSubjectChange: vi.fn(),
  onApproveRequest: vi.fn(),
  onDenyRequest: vi.fn(),
  onRenew: vi.fn(),
  onRevoke: vi.fn(),
  onCreate: vi.fn().mockResolvedValue(true),
  onReload: vi.fn(),
};

const grant = {
  id: "grant-1",
  subject: "agent-a",
  scopes: ["identity.basic"],
  depth: "facts",
  active: true,
  created_at: "2026-07-23T00:00:00Z",
};

const request = {
  id: "req-1",
  subject: "agent-c",
  requested_scopes: ["identity.basic"],
  depth: "facts",
  requested_ttl_seconds: 3600,
  justification: "need this to greet the user by name",
  status: "pending" as const,
  created_at: "2026-07-26T00:00:00Z",
};

describe("GrantsView", () => {
  it("shows each of the three errors on its own", () => {
    render(<GrantsView {...noProps} list={{ ...noProps.list, loadError: "grants" }} requestsLoadError="requests" error="change" />);
    for (const message of ["grants", "requests", "change"]) expect(screen.getByText(message)).toBeInTheDocument();
  });

  it("puts only list items in the list, the empty state included", () => {
    render(<GrantsView {...noProps} />);
    expect(screen.getByText("No grants for this subject.").tagName).toBe("LI");
  });

  it("says of the list only what is known", () => {
    const { rerender } = render(<GrantsView {...noProps} />);
    const show = (list: Partial<GrantsViewProps["list"]>, grants = [grant]) =>
      rerender(<GrantsView {...noProps} grants={grants} list={{ ...noProps.list, ...list }} />);
    const status = screen.getByRole("status");

    show({});
    expect(status).toHaveTextContent("1 grant loaded. There are no older ones.");
    show({ hasMore: true }, [grant, { ...grant, id: "grant-2" }]);
    expect(status).toHaveTextContent("2 grants loaded. There are older ones.");
    show({ status: "loading" });
    expect(status).toHaveTextContent("Loading grants…");
    show({ status: "failed" });
    expect(status).toHaveTextContent("These grants were loaded earlier. Some may have changed since, or be missing.");
  });

  it("calls the list empty only when it has loaded and nothing more is to come", () => {
    const { rerender } = render(<GrantsView {...noProps} />);
    expect(screen.getByText("No grants for this subject.")).toBeInTheDocument();
    for (const list of [{ status: "loading" }, { status: "failed" }, { hasMore: true }] as const) {
      rerender(<GrantsView {...noProps} list={{ ...noProps.list, ...list }} />);
      expect(screen.queryByText("No grants for this subject.")).not.toBeInTheDocument();
    }
  });

  it("locks what is being changed, or every grant", () => {
    const shown = { grants: [grant, { ...grant, id: "grant-2" }], requests: [request] };
    const { rerender } = render(<GrantsView {...noProps} {...shown} busyIds={["grant-1"]} />);
    const enabled = () => screen.getAllByRole("button").filter((b) => !b.hasAttribute("disabled")).map((b) => b.textContent);
    expect(enabled()).toEqual(["Approve", "Deny", "Renew", "Revoke", "Create grant"]);
    rerender(<GrantsView {...noProps} {...shown} busyIds={["req-1"]} />);
    expect(enabled()).toEqual(["Renew", "Revoke", "Renew", "Revoke", "Create grant"]);
    rerender(<GrantsView {...noProps} {...shown} grantsLocked />);
    expect(enabled()).toEqual(["Approve", "Deny", "Create grant"]);
  });

  it("offers no actions on a grant that is no longer active", () => {
    render(<GrantsView {...noProps} grants={[{ ...grant, active: false, revoked_at: "2026-08-01T00:00:00Z" }]} />);
    expect(screen.getByText(/revoked/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Revoke" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Renew" })).not.toBeInTheDocument();
  });

  it("passes on which grant or request a button is about", async () => {
    const on = { onRenew: vi.fn(), onRevoke: vi.fn(), onApproveRequest: vi.fn(), onDenyRequest: vi.fn() };
    render(<GrantsView {...noProps} {...on} grants={[grant]} requests={[request]} />);
    for (const name of ["Renew", "Revoke", "Approve", "Deny"]) await userEvent.click(screen.getByRole("button", { name }));
    expect(on.onRenew).toHaveBeenCalledExactlyOnceWith("grant-1");
    expect(on.onRevoke).toHaveBeenCalledExactlyOnceWith("grant-1");
    expect(on.onApproveRequest).toHaveBeenCalledExactlyOnceWith("req-1");
    expect(on.onDenyRequest).toHaveBeenCalledExactlyOnceWith("req-1");
  });

  it("clears the scopes only when the grant was created", async () => {
    const onCreate = vi.fn().mockResolvedValueOnce(false).mockResolvedValueOnce(true);
    render(<GrantsView {...noProps} onCreate={onCreate} />);
    const scopes = screen.getByLabelText(/Scopes/);
    await userEvent.type(scopes, "identity.basic");
    await userEvent.type(screen.getByLabelText(/TTL/), "5");

    await userEvent.click(screen.getByRole("button", { name: "Create grant" }));
    expect(onCreate).toHaveBeenCalledWith({ scopes: "identity.basic", depth: "facts", ttlMinutes: "5" });
    expect(scopes).toHaveValue("identity.basic");

    await userEvent.click(screen.getByRole("button", { name: "Create grant" }));
    expect(scopes).toHaveValue("");
  });
});
