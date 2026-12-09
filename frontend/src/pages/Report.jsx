import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { getScan } from "../api";

const SEVERITY_ORDER = { high: 0, medium: 1, low: 2 };

export default function Report() {
  const { id } = useParams();
  const [scan, setScan] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [slowNotice, setSlowNotice] = useState(false);
  const [copied, setCopied] = useState(false);

  async function loadReport() {
    setLoading(true);
    setError(null);
    setSlowNotice(false);
    const timer = setTimeout(() => setSlowNotice(true), 5000);
    try {
      const data = await getScan(id);
      setScan(data);
    } catch (err) {
      setError(err);
    } finally {
      clearTimeout(timer);
      setSlowNotice(false);
      setLoading(false);
    }
  }

  useEffect(() => {
    loadReport();
  }, [id]);

  async function handleCopyLink() {
    try {
      await navigator.clipboard.writeText(window.location.href);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      setCopied(false);
    }
  }

  if (loading) {
    return (
      <div className="page">
        <div className="card">
          <p>Loading report...</p>
          {slowNotice && (
            <p className="alert alert-info">
              The server may take up to a minute to wake up.
            </p>
          )}
        </div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="page">
        <div className="card">
          <h1>{error.status === 404 ? "Report not found" : "Error loading report"}</h1>
          <p className="alert alert-error">{error.message}</p>
          <div className="actions-row">
            {error.isNetwork && (
              <button type="button" className="btn-secondary" onClick={loadReport}>
                Retry
              </button>
            )}
            <Link to="/" className="btn-primary">
              Back to Home
            </Link>
          </div>
        </div>
      </div>
    );
  }

  if (scan.status === "queued" || scan.status === "running") {
    return (
      <div className="page">
        <div className="card">
          <h1>Scan still in progress</h1>
          <p className="muted">Status: {scan.status}</p>
          <Link to={`/scan/${id}`} className="btn-primary">
            View live progress
          </Link>
        </div>
      </div>
    );
  }

  if (scan.status === "failed" || !scan.report) {
    return (
      <div className="page">
        <div className="card">
          <h1>Scan failed</h1>
          <p className="alert alert-error">{scan.error || "No report available."}</p>
          <Link to="/" className="btn-primary">
            Try again
          </Link>
        </div>
      </div>
    );
  }

  const report = scan.report;
  const counts = report.counts || {};
  const sortedFindings = [...(report.findings || [])].sort(
    (a, b) =>
      (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9)
  );

  return (
    <div className="page">
      <section className="card report-header">
        <div className="report-title-row">
          <div>
            <h1>{report.repo}</h1>
            <p className="muted">
              Scanned branch: {report.branch} @ <code>{report.sha}</code>
            </p>
          </div>
          <div className="scan-badges">
            <span className="badge">{report.mode}</span>
            {scan.cached && <span className="badge badge-cached">cached</span>}
            <button type="button" className="btn-secondary" onClick={handleCopyLink}>
              {copied ? "Copied!" : "Copy link"}
            </button>
          </div>
        </div>

        <p className="summary-line">
          {counts.candidates ?? 0} found, {counts.verified ?? 0} verified;{" "}
          {report.files_scanned ?? 0} of {report.files_total ?? 0} files scanned
          {counts.not_checked > 0 ? ` · Not checked: ${counts.not_checked}` : ""}
        </p>

        {report.note && <p className="alert alert-info">{report.note}</p>}
        {report.message && <p className="alert alert-info">{report.message}</p>}
      </section>

      {report.mode === "rules_only" && (
        <section className="card">
          <p className="alert alert-warn">
            AI review was unavailable. These are rule-based matches, not AI-verified
          </p>
          {report.hidden_low_note && (
            <p className="muted">{report.hidden_low_note}</p>
          )}
          <div className="findings-list">
            {(report.rule_matches || []).map((m, idx) => (
              <article key={idx} className="finding-card">
                <div className="finding-head">
                  <span className={`severity-badge sev-${m.severity}`}>
                    {m.severity}
                  </span>
                  <h3>{m.title}</h3>
                  <code className="location">
                    {m.file}:{m.line}
                  </code>
                </div>
                <pre className="code-block">
                  <code>{m.snippet}</code>
                </pre>
              </article>
            ))}
          </div>
        </section>
      )}

      {report.mode !== "rules_only" && (
        <section className="findings-section">
          <h2>Verified Findings ({sortedFindings.length})</h2>
          {sortedFindings.length === 0 ? (
            <div className="card">
              <p className="muted">No verified security vulnerabilities found.</p>
            </div>
          ) : (
            <div className="findings-list">
              {sortedFindings.map((f, idx) => (
                <article key={idx} className="card finding-card">
                  <div className="finding-head">
                    <span className={`severity-badge sev-${f.severity}`}>
                      {f.severity}
                    </span>
                    <h3>{f.title}</h3>
                    <code className="location">
                      {f.file}:{f.line}
                    </code>
                  </div>

                  <pre className="code-block">
                    <code>{f.evidence}</code>
                  </pre>

                  <p className="finding-reason">{f.reason}</p>

                  <div className="fix-block">
                    <strong>Suggested fix:</strong>
                    <p>{f.fix}</p>
                  </div>
                </article>
              ))}
            </div>
          )}
        </section>
      )}

      {report.limitations && (
        <p className="limitations-text">{report.limitations}</p>
      )}
    </div>
  );
}
