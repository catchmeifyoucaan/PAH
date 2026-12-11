import { useEffect, useId, useState } from 'react';
import { api, apiErrorMessages } from '../api/client.js';
import { REVIEW_STATUSES, reviewStatusLabel } from '../lib/findingReview.js';
import { Button } from './ui.jsx';

export default function FindingReview({ findingId, review, onChange, onDirtyChange, children }) {
  const headingId = useId();
  const decisionId = useId();
  const rationaleId = useId();
  const [draftStatus, setDraftStatus] = useState(null);
  const [rationale, setRationale] = useState('');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState(null);
  const [saved, setSaved] = useState(false);
  const [stale, setStale] = useState(false);
  const status = draftStatus ?? review.status;
  const dirty = status !== review.status || rationale.length > 0;

  useEffect(() => {
    onDirtyChange(dirty || saving);
    return () => onDirtyChange(false);
  }, [dirty, onDirtyChange, saving]);

  async function saveDecision(event) {
    event.preventDefault();
    if (saving || stale || !rationale.trim()) return;
    setError(null);
    setSaved(false);
    setSaving(true);
    try {
      const next = await api.recordFindingReview(findingId, {
        expectedRevision: review.revision,
        rationale,
        status,
      });
      onChange(next);
      setDraftStatus(null);
      setRationale('');
      setSaved(true);
    } catch (err) {
      setError(apiErrorMessages(err, { includeField: false }).join(' '));
      if (err.status === 409) {
        setDraftStatus(status);
        setStale(true);
      }
    } finally {
      setSaving(false);
    }
  }

  async function loadLatest() {
    setSaving(true);
    setError(null);
    try {
      const latest = await api.vulnerability(findingId);
      onChange(latest.review);
      setStale(false);
    } catch (err) {
      setError(err.message);
    } finally {
      setSaving(false);
    }
  }

  return (
    <section aria-labelledby={headingId} className="finding-review">
      <header className="finding-review-header">
        <h2 id={headingId}>Human review</h2>
        <span className="finding-review-status">{reviewStatusLabel(review.status)}</span>
      </header>
      <p style={{ color: 'var(--text-2)', fontSize: 12, margin: '8px 0 14px' }}>
        This is the maintainer’s decision history. It starts empty until someone records a decision; automated analysis
        and follow-up belong in the separate Super Triager tab.
      </p>
      {children}
      <form onSubmit={saveDecision} className="finding-review-form">
        <div className="finding-review-field">
          <label htmlFor={decisionId}>Decision</label>
          <select
            id={decisionId}
            value={status}
            disabled={saving}
            onChange={(event) => {
              setDraftStatus(event.target.value);
              setSaved(false);
            }}
          >
            {REVIEW_STATUSES.map(({ value, label }) => (
              <option key={value} value={value}>
                {label}
              </option>
            ))}
          </select>
        </div>
        <div className="finding-review-field">
          <label htmlFor={rationaleId}>Rationale</label>
          <textarea
            id={rationaleId}
            value={rationale}
            maxLength={2000}
            rows={3}
            required
            disabled={saving}
            onChange={(event) => {
              setRationale(event.target.value);
              setSaved(false);
            }}
          />
        </div>
        <div className="finding-review-actions">
          <Button type="submit" disabled={saving || stale || !rationale.trim()}>
            Save decision
          </Button>
          {stale && (
            <Button variant="ghost" onClick={loadLatest} disabled={saving}>
              Load latest decision
            </Button>
          )}
          {saved && <span role="status">Decision saved.</span>}
        </div>
        {error && (
          <p role="alert" className="finding-review-error">
            {error}
          </p>
        )}
      </form>
      <h3>Review history</h3>
      {review.history.length > 0 ? (
        <>
          <ol className="finding-review-history">
            {review.history.map((entry) => (
              <li key={entry.revision}>
                <div className="finding-review-header">
                  <strong>{reviewStatusLabel(entry.status)}</strong>
                  <time dateTime={entry.recordedAt}>{new Date(entry.recordedAt).toLocaleString()}</time>
                </div>
                <p>{entry.rationale}</p>
              </li>
            ))}
          </ol>
          {review.revision > review.history.length && <p>Showing the latest {review.history.length} decisions.</p>}
        </>
      ) : (
        <p>No review decisions yet.</p>
      )}
    </section>
  );
}
