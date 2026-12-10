import { useEffect, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { createScan, getExamples, getLimits } from "../api";
import { ErrorBox, LoadingSkeleton } from "../components/StatusBox";

export default function Home() {
  const navigate = useNavigate();
  const [url, setUrl] = useState("");
  const [focus, setFocus] = useState("all");
  const [depth, setDepth] = useState("quick");
  const [validationError, setValidationError] = useState("");
  const [submitError, setSubmitError] = useState(null);
  const [submitting, setSubmitting] = useState(false);

  const [examples, setExamples] = useState([]);
  const [limits, setLimits] = useState(null);
  const [loadingMeta, setLoadingMeta] = useState(true);
  const [metaError, setMetaError] = useState("");
  const [slowNotice, setSlowNotice] = useState(false);
  const [highlightExamples, setHighlightExamples] = useState(false);

  async function loadMeta() {
    setLoadingMeta(true);
    setMetaError("");
    setSlowNotice(false);
    const timer = setTimeout(() => setSlowNotice(true), 5000);
    try {
      const [exData, limData] = await Promise.all([getExamples(), getLimits()]);
      setExamples(Array.isArray(exData) ? exData : []);
      setLimits(limData);
    } catch (err) {
      setMetaError(err.message);
    } finally {
      clearTimeout(timer);
      setSlowNotice(false);
      setLoadingMeta(false);
    }
  }

  useEffect(() => {
    loadMeta();
  }, []);

  async function handleSubmit(e) {
    e.preventDefault();
    setValidationError("");
    setSubmitError(null);
    setHighlightExamples(false);

    const trimmed = url.trim();
    if (!trimmed.startsWith("https://github.com/")) {
      setValidationError(
        "Please enter a valid GitHub URL starting with https://github.com/"
      );
      return;
    }

    setSubmitting(true);
    const timer = setTimeout(() => setSlowNotice(true), 5000);
    try {
      const res = await createScan(trimmed, focus, depth);
      if (res.status === "done") {
        navigate(`/report/${res.id}`);
      } else {
        navigate(`/scan/${res.id}`);
      }
    } catch (err) {
      setSubmitError(err);
      if (err.status === 429) {
        setHighlightExamples(true);
      }
    } finally {
      clearTimeout(timer);
      setSlowNotice(false);
      setSubmitting(false);
    }
  }

  const resetLocal =
    submitError?.data?.resets_at &&
    new Date(submitError.data.resets_at).toLocaleString();

  return (
    <div className="page">
      <section className="hero">
        <h1>Repo Doctor</h1>
        <p className="subtitle">
          AI-verified security review for public GitHub repositories.
        </p>
        <div className="steps-row" aria-label="How it works">
          <span className="step-chip">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
              <circle cx="11" cy="11" r="8" />
              <line x1="21" y1="21" x2="16.65" y2="16.65" />
            </svg>
            Scan
          </span>
          <span className="step-chip">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
              <path d="M12 2l7 4v6c0 5-3.5 9.5-7 10-3.5-.5-7-5-7-10V6l7-4z" />
              <path d="M9 12l2 2 4-4" />
            </svg>
            Verify
          </span>
          <span className="step-chip">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
              <polyline points="16 18 22 12 16 6" />
              <polyline points="8 6 2 12 8 18" />
            </svg>
            Fix
          </span>
        </div>
      </section>

      <section className="card">
        <form onSubmit={handleSubmit} className="scan-form" noValidate>
          <div className="field">
            <label htmlFor="repo-url">GitHub Repository URL</label>
            <input
              id="repo-url"
              type="url"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="https://github.com/owner/repo"
              required
            />
            <p className="helper-text">
              Public GitHub repos only. Default branch is scanned.
            </p>
          </div>

          <div className="form-row">
            <div className="field">
              <label htmlFor="focus-select">Focus</label>
              <select
                id="focus-select"
                value={focus}
                onChange={(e) => setFocus(e.target.value)}
              >
                <option value="all">All</option>
                <option value="security">Security</option>
                <option value="secrets">Secrets</option>
              </select>
            </div>

            <div className="field">
              <label htmlFor="depth-select">Depth</label>
              <select
                id="depth-select"
                value={depth}
                onChange={(e) => setDepth(e.target.value)}
              >
                <option value="quick">Quick</option>
                <option value="standard">Standard</option>
              </select>
            </div>

            <div className="field field-submit">
              <button type="submit" className="btn-primary" disabled={submitting}>
                {submitting ? "Starting..." : "Scan"}
              </button>
            </div>
          </div>

          {validationError && <ErrorBox message={validationError} />}

          {slowNotice && (
            <p className="alert alert-info">
              The server may take up to a minute to wake up.
            </p>
          )}

          {submitError && (
            <div className="alert alert-error" role="alert">
              <p>{submitError.message}</p>
              {submitError.status === 429 && resetLocal && (
                <p className="muted">Limits reset at: {resetLocal}</p>
              )}
              {submitError.isNetwork && (
                <div>
                  <button
                    type="button"
                    className="btn-secondary"
                    onClick={handleSubmit}
                  >
                    Retry
                  </button>
                </div>
              )}
            </div>
          )}
        </form>

        <div className="limits-bar">
          {loadingMeta ? (
            <span className="muted">Checking daily limits...</span>
          ) : metaError ? (
            <div className="inline-error">
              <span>{metaError}</span>
              <button type="button" className="btn-secondary" onClick={loadMeta}>
                Retry
              </button>
            </div>
          ) : (
            limits && (
              <span className="limits-pill">
                Scans left today: <strong>{limits.scans_left_today_for_you}</strong> · Global:{" "}
                <strong>{limits.scans_left_today_global}</strong>
              </span>
            )
          )}
        </div>
      </section>

      <section className={highlightExamples ? "examples-section highlighted" : "examples-section"}>
        <h2>Try an example</h2>
        {loadingMeta ? (
          <div className="card">
            <LoadingSkeleton label="Loading examples" />
          </div>
        ) : examples.length === 0 ? (
          <div className="empty-card">
            <strong>No pre-seeded examples yet</strong>
            Paste any public GitHub URL above to run a live scan.
          </div>
        ) : (
          <div className="card-grid">
            {examples.map((ex) => (
              <Link key={ex.id} to={`/report/${ex.id}`} className="example-card">
                <div className="example-repo">{ex.repo}</div>
                <div className="example-meta">
                  <span>
                    {ex.branch} @ <code>{ex.sha}</code>
                  </span>
                  <span className="badge">{ex.verified_count} verified</span>
                </div>
                {ex.severity_counts && (
                  <div className="mini-severities">
                    {["high", "medium", "low"].map(
                      (sev) =>
                        ex.severity_counts[sev] > 0 && (
                          <span key={sev} className={`severity-badge sev-${sev}`}>
                            {sev} {ex.severity_counts[sev]}
                          </span>
                        )
                    )}
                  </div>
                )}
              </Link>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
