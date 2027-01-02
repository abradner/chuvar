// The page: calls the hook and hands the result to the view, nothing more
// (AGENTS.md §6, "UI component standard").
import { GrantsView } from "./GrantsView";
import { useGrants } from "./useGrants";

export function GrantsPage() {
  const { setSubject, decideRequest, renew, revoke, create, reload, ...shown } = useGrants();

  return (
    <GrantsView
      {...shown}
      onSubjectChange={setSubject}
      onApproveRequest={(id) => decideRequest(id, "approve")}
      onDenyRequest={(id) => decideRequest(id, "deny")}
      onRenew={renew}
      onRevoke={revoke}
      onCreate={create}
      onReload={reload}
    />
  );
}
