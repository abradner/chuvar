// The control below a list: loads the next page or, if there is no going on
// from where the list stands, the list again.
export interface LoadMoreProps {
  offer: "more" | "reload" | null;
  loading: boolean;
  error: string | null;
  onLoadMore: () => void;
  onReload: () => void;
}

export function LoadMore({ offer, loading, error, onLoadMore, onReload }: LoadMoreProps) {
  if (!offer) return null;
  return (
    <div className="load-more">
      {error && (
        <p className="error" role="alert">
          Could not load more: {error}. What was already loaded is still shown.
        </p>
      )}
      {/* aria-disabled and not disabled: a disabled button loses the keyboard focus. */}
      <button
        type="button"
        className="secondary"
        aria-disabled={loading}
        onClick={loading ? undefined : offer === "more" ? onLoadMore : onReload}
      >
        {loading ? "Loading…" : offer === "more" ? "Load more" : "Reload from the top"}
      </button>
    </div>
  );
}
