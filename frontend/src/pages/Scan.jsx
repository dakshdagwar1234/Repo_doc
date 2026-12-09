import { useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { getScan } from "../api";

const POLL_INTERVAL_MS = 2000;
const MAX_POLL_MS = 6 * 60 * 1000;

function formatEvent(ev) {
  if (ev.type === "status") return ev.message;
  if (ev.type === "tool") {
    return `Tool: ${ev.name} (${ev.detail}) — ${ev.tool_calls || 0} call(s)`;
  }
  if (ev.type === "report") {
    return `Agent proposed ${ev.count} candidate finding(s)`;
  }
  return JSON.stringify(ev);
}

export default function Scan() {
  const { id } = useParams();
  const navigate = useNavigate();

  const [scan, setScan] = useState(null);
  const [error, setError] = useState(null);
  const [slowNotice, setSlowNotice] = useState(false);
  const [timedOutClient, setTimedOutClient] = useState(false);
  const [elapsedSec, setElapsedSec] = useState(0);
  const [retryTick, setRetryTick] = useState(0);

  useEffect(() => {
    let cancelled = false;
    let pollTimer = null;
    const startedAt = Date.now();

    const elapsedTimer = setInterval(() => {
      if (!cancelled) {
        setElapsedSec(Math.floor((Date.now() - startedAt) / 1000));
      }
    }, 1000);

    async function fetchOnce(isFirst) {
      const slowTimer = isFirst ? setTimeout(() => !cancelled && setSlowNotice(true), 5000) : null;
      try {
        const data = await getScan(id);
        if (cancelled) return;
        setSlowNotice(false);
        setError(null);
        setScan(data);

        if (data.status === "done") {
          clearInterval(pollTimer);
          navigate(`/report/${id}`, { replace: true });
        } else if (data.status === "failed") {
          clearInterval(pollTimer);
        } else if (Date.now() - startedAt >= MAX_POLL_MS) {
          clearInterval(pollTimer);
          setTimedOutClient(true);
        }
      } catch (err) {
        if (cancelled) return;
        setSlowNotice(false);
        setError(err);
        if (err.status === 404) {
          clearInterval(pollTimer);
        }
      } finally {
        if (slowTimer) clearTimeout(slowTimer);
      }
    }

    fetchOnce(true);
    pollTimer = setInterval(() => fetchOnce(false), POLL_INTERVAL_MS);

    return () => {
      cancelled = true;
      clearInterval(pollTimer);
      clearInterval(elapsedTimer);
    };
  }, [id, navigate, retryTick]);

  if (error?.status === 404) {
    return (
      <div className="page">
        <div className="card">
          <h1>Scan not found</h1>
          <p className="muted">This scan ID does not exist or has expired.</p>
          <Link to="/" className="btn-primary">
            Back to Home
          </Link>
        </div>
      </div>
    );
  }

  return (
    <div className="page">
      <div className="card">
        <div className="scan-header">
          <div>
            <h1>Scanning Repository</h1>
            {scan && (
              <p className="muted">
                {scan.repo} ({scan.branch} @ <code>{scan.sha}</code>)
              </p>
            )}
          </div>
          <div className="scan-badges">
            <span className={`badge status-${scan?.status || "queued"}`}>
              {scan?.status === "running" && <span className="pulse-dot" aria-hidden="true" />}
              {scan?.status || "loading"}
            </span>
            <span className="elapsed-badge">{elapsedSec}s</span>
          </div>
        </div>

        {slowNotice && (
          <p className="alert alert-info">
            The server may take up to a minute to wake up.
          </p>
        )}

        {error && (
          <div className="alert alert-error" role="alert">
            <p>{error.message}</p>
            {error.isNetwork && (
              <button
                type="button"
                className="btn-secondary"
                onClick={() => setRetryTick((t) => t + 1)}
              >
                Retry
              </button>
            )}
          </div>
        )}

        {timedOutClient && (
          <div className="alert alert-error" role="alert">
            <p>Polling stopped after 6 minutes. Check History or try scanning again.</p>
            <Link to="/" className="btn-secondary">
              Back to Home
            </Link>
          </div>
        )}

        {scan?.status === "failed" && (
          <div className="alert alert-error" role="alert">
            <p>{scan.error || "Scan failed."}</p>
            <Link to="/" className="btn-primary">
              Try again
            </Link>
          </div>
        )}

        <h2>Live Trace</h2>
        {!scan ? (
          <div className="skeleton" aria-busy="true" aria-label="Connecting to scan status">
            <div className="skeleton-line medium" />
            <div className="skeleton-line short" />
            <div className="skeleton-line medium" />
          </div>
        ) : scan.events.length === 0 ? (
          <p className="muted">Waiting in queue...</p>
        ) : (
          <ul className="timeline">
            {scan.events.map((ev, idx) => {
              const isLatest = idx === scan.events.length - 1;
              return (
                <li
                  key={idx}
                  className={isLatest ? "timeline-item latest" : "timeline-item"}
                >
                  {formatEvent(ev)}
                </li>
              );
            })}
          </ul>
        )}
      </div>
    </div>
  );
}
