export function LoadingSkeleton({ label = "Loading...", slowNotice = false }) {
  return (
    <div className="skeleton" aria-busy="true" aria-label={label}>
      <div className="skeleton-line medium" />
      <div className="skeleton-line short" />
      <div className="skeleton-line medium" />
      {slowNotice && (
        <p className="alert alert-info">
          The server may take up to a minute to wake up.
        </p>
      )}
    </div>
  );
}

export function LoadingCard({ label = "Loading...", slowNotice = false }) {
  return (
    <div className="page">
      <div className="card">
        <LoadingSkeleton label={label} slowNotice={slowNotice} />
      </div>
    </div>
  );
}

export function ErrorBox({ message, canRetry = false, onRetry }) {
  return (
    <div className="alert alert-error" role="alert">
      <p>{message}</p>
      {canRetry && onRetry && (
        <div>
          <button type="button" className="btn-secondary" onClick={onRetry}>
            Retry
          </button>
        </div>
      )}
    </div>
  );
}
