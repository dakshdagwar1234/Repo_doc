import { useEffect, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { createScan, getExamples, getLimits } from "../api";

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
          Paste a public GitHub repository URL to run an AI-verified security scan.
        </p>
        <p className="how-it-works">Scan · Verify · Fix</p>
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

          {validationError && (
            <p className="alert alert-error" role="alert">
              {validationError}
            </p>
          )}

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
                <button
                  type="button"
                  className="btn-secondary"
                  onClick={handleSubmit}
                >
                  Retry
                </button>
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
          <div className="card skeleton" aria-busy="true" aria-label="Loading examples">
            <div className="skeleton-line medium" />
            <div className="skeleton-line short" />
          </div>
        ) : examples.length === 0 ? (
          <div className="empty-card">
            No pre-seeded examples available yet. Paste any public GitHub URL above to start a scan.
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
              </Link>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
