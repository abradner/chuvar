import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, it, vi } from "vitest";
import { LoadMore } from "./LoadMore";

it.each(["more", "reload"] as const)("does what it offers (%s), but not while something is loading", async (offer) => {
  const on = { more: vi.fn(), reload: vi.fn() };
  const show = (loading: boolean) => (
    <LoadMore offer={offer} loading={loading} error={null} onLoadMore={on.more} onReload={on.reload} />
  );
  const { rerender } = render(show(true));
  await userEvent.click(screen.getByRole("button", { name: "Loading…" }));
  expect(on.more).not.toHaveBeenCalled();
  expect(on.reload).not.toHaveBeenCalled();

  rerender(show(false));
  await userEvent.click(screen.getByRole("button"));
  expect(on[offer]).toHaveBeenCalledOnce();
  expect(on[offer === "more" ? "reload" : "more"]).not.toHaveBeenCalled();
});
