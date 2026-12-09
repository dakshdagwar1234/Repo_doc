import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { getHistory } from "../api";

export default function History() {
  const [items, setItems] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [slowNotice, setSlowNotice] = useState(false);

  async function loadHistory() {
    setLoading(true);
    setError(null);
    setSlowNotice(false);
    const timer = setTimeout(() => setSlowNotice(true), 5000);
    try {
      const data = await getHistory();
      setItems(Array.isArray(data) ? data : []);
    } catch (err) {
      setError(err);
    } finally {
      clearTimeout(timer);
      setSlowNotice(false);
      setLoading(false);
    }
  }

  useEffect(() => {
    loadHistory();
  }, []);

  return (
    <div className="page">
      <div className="card">
        <div className="history-header">
          <h1>Scan History</h1>
          <p className="muted">History is tied to this browser.</p>
        </div>

        {loading && (
          <div className="skeleton" aria-busy="true" aria-label="Loading history">
            <div className="skeleton-line medium" />
            <div className="skeleton-line short" />
            {slowNotice && (
              <p className="alert alert-info">
                The server may take up to a minute to wake up.
              </p>
            )}
          </div>
        )}

        {error && (
          <div className="alert alert-error" role="alert">
            <p>{error.message}</p>
            {error.isNetwork && (
              <button type="button" className="btn-secondary" onClick={loadHistory}>
                Retry
              </button>
            )}
          </div>
        )}

        {!loading && !error && items.length === 0 && (
          <p className="muted">
            No scans yet in this browser. <Link to="/">Run your first scan</Link>.
          </p>
        )}

        {!loading && !error && items.length > 0 && (
          <div className="history-list">
            {items.map((item) => {
              const target =
                item.status === "done" ? `/report/${item.id}` : `/scan/${item.id}`;
              return (
                <Link key={item.id} to={target} className="history-row">
                  <div>
                    <div className="history-repo">{item.repo}</div>
                    <div className="muted">
                      {item.branch} @ <code>{item.sha}</code> ·{" "}
                      {new Date(item.created_at).toLocaleString()}
                    </div>
                  </div>
                  <div className="scan-badges">
                    <span className={`badge status-${item.status}`}>
                      {item.status}
                    </span>
                    {item.mode && <span className="badge">{item.mode}</span>}
                    {item.status === "done" && (
                      <span className="badge">{item.verified_count} verified</span>
                    )}
                  </div>
                </Link>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
