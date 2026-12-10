import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { getHistory } from "../api";
import { ErrorBox, LoadingSkeleton } from "../components/StatusBox";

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

        {loading && <LoadingSkeleton label="Loading history" slowNotice={slowNotice} />}

        {error && (
          <ErrorBox
            message={error.message}
            canRetry={error.isNetwork}
            onRetry={loadHistory}
          />
        )}

        {!loading && !error && items.length === 0 && (
          <div className="empty-card">
            <strong>No scans yet in this browser</strong>
            <Link to="/">Run your first scan</Link> to see it listed here.
          </div>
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
