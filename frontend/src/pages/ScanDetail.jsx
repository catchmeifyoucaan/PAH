import { useEffect, useId, useMemo, useRef, useState } from 'react';
import { Link, useParams, useNavigate, useSearchParams } from 'react-router-dom';
import { api, ApiError } from '../api/client.js';
import { useFetch } from '../lib/useFetch.js';
import { buildWebInvestigationGraph } from '../lib/webInvestigationGraph.js';
import { usePageChrome } from '../context/ui.jsx';
import { CardLinkOverlay, Spinner, ErrorState, StatusBadge, Button } from '../components/ui.jsx';
import LinkifiedText from '../components/LinkifiedText.jsx';
import {
  sevColor,
  findingSeverity,
  providerCapacityAutoscalePresentation,
  rateLimitPresentation,
  rateLimitRetryText,
  storageWarningPresentation,
} from '../lib/format.js';
import { isScanDeletable, postOutputSummary } from '../lib/scanPresentation.js';
import { configuredModelCatalog, configuredModelProviders } from '../lib/modelProviders.js';
import { createLatestFieldMutationQueue } from '../lib/latestMutation.js';
import { duplicateScanPath } from '../lib/scanDuplication.js';
import { useUnsavedChangesPrompt } from '../lib/useUnsavedChangesPrompt.js';
import ModelConfiguration, {
  modelConfigurationForCatalog,
  modelConfigurationIsValid,
} from '../components/ModelConfiguration.jsx';
import { usePagination } from '../lib/usePagination.js';
import { REVIEW_STATUSES, reviewStatusLabel } from '../lib/findingReview.js';
import Pagination from '../components/Pagination.jsx';
import AuthProfilesEditor, {
  authProfilesFromApi,
  authProfilesPayload,
  validateAuthProfiles,
} from '../components/AuthProfilesEditor.jsx';

export function scanActions(status) {
  const active = ['prewarming_cache', 'running', 'post_processing'].includes(status);
  return {
    canPause: active,
    canResume: ['paused', 'failed', 'stopped'].includes(status),
    canStop: ['queued', 'pending', 'prewarming_cache', 'running', 'rate_limited', 'paused', 'post_processing'].includes(
      status
    ),
    canDelete: isScanDeletable(status),
    stopLabel: ['queued', 'pending'].includes(status) ? 'Cancel' : status === 'rate_limited' ? 'Stop retrying' : 'Stop',
  };
}

export default function ScanDetail() {
  const { id } = useParams();
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  const reviewFilterId = useId();
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState(null);
  const [extrasOpen, setExtrasOpen] = useState(false);
  const [reviewError, setReviewError] = useState(null);
  const reviewMutations = useRef(createLatestFieldMutationQueue());
  const { data: scan, loading, error, reload } = useFetch(() => api.scan(id), [id], { pollMs: 1000 });
  const {
    data: vulns,
    loading: vulnsLoading,
    error: vulnsError,
    reload: reloadVulns,
    setData: setVulns,
  } = useFetch(
    () => api.scanVulnerabilities(id).then((records) => reviewMutations.current.overlayRecords(records)),
    [id],
    { pollMs: 1000 }
  );
  const {
    data: modelReferences,
    loading: modelReferencesLoading,
    error: modelReferencesError,
    reload: reloadModelReferences,
  } = useFetch(
    () =>
      Promise.all([api.modelProviders(), api.modelCatalog()]).then(([providers, catalog]) => ({
        providers: configuredModelProviders(providers),
        catalog: configuredModelCatalog(catalog),
      })),
    [],
    { pollMs: 5000 }
  );

  useEffect(() => {
    reviewMutations.current.dispose();
    const queue = createLatestFieldMutationQueue();
    reviewMutations.current = queue;
    setReviewError(null);
    return () => queue.dispose();
  }, [id]);

  const list = vulns || [];
  const reviewFilter = REVIEW_STATUSES.find(({ value }) => value === searchParams.get('review'))?.value ?? 'all';
  const reviewSearch = reviewFilter === 'all' ? '' : `?review=${reviewFilter}`;
  const filteredFindings =
    reviewFilter === 'all' ? list : list.filter((finding) => (finding.reviewStatus ?? 'unreviewed') === reviewFilter);
  const findingPages = usePagination(filteredFindings, { pageSize: 20, resetKey: `${id}:${reviewFilter}` });

  const setStatus = async (status) => {
    setBusy(true);
    setActionError(null);
    try {
      await api.updateScanStatus(id, status);
      reload();
    } catch (statusError) {
      setActionError(statusError);
    } finally {
      setBusy(false);
    }
  };

  const saveRunSettings = async (settings) => {
    await api.updateScan(id, settings);
    reload();
  };

  const deleteScan = async () => {
    const confirmed = window.confirm(
      'Permanently delete this scan and all findings, attempts, logs, and review data? This cannot be undone.'
    );
    if (!confirmed) return;
    setBusy(true);
    setActionError(null);
    try {
      await api.deleteScan(id);
      navigate('/scans', { replace: true });
    } catch (deleteError) {
      setActionError(deleteError);
      setBusy(false);
    }
  };

  // Optimistically update review fields. Per-record queues ensure rapid clicks
  // reach the server in order, and pending overlays survive background polls.
  const saveVuln = (vuln, patch) => {
    const fields = Object.keys(patch);
    setReviewError(null);
    setVulns((prev) => (prev || []).map((item) => (item.id === vuln.id ? { ...item, ...patch } : item)));
    for (const field of fields) {
      const value = patch[field];
      reviewMutations.current.enqueue({
        scope: vuln.id,
        field,
        value,
        mutate: () => api.updateVulnerability(vuln.id, { [field]: value }),
        onSuccess: (saved) => {
          if (!saved) return;
          setVulns((prev) =>
            (prev || []).map((item) => (item.id === vuln.id ? { ...item, [field]: saved[field] } : item))
          );
        },
        onError: (saveError) => {
          setReviewError(saveError);
          reloadVulns();
        },
      });
    }
  };
  const cycleInteresting = (v, e) => {
    e.stopPropagation();
    const cur = v.interesting ?? null;
    const next = cur === null ? 1 : cur === 1 ? 0 : null;
    saveVuln(v, { interesting: next });
  };

  usePageChrome(
    [
      { label: 'Scans', to: '/scans' },
      { label: scan?.repoDisplay || scan?.repoFull || '…', active: true },
    ],
    null,
    [scan?.repoDisplay]
  );

  if (loading)
    return (
      <div style={{ padding: 26 }}>
        <Spinner />
      </div>
    );
  if (error)
    return (
      <div style={{ padding: 26 }}>
        <ErrorState error={error} onRetry={reload} />
      </div>
    );
  if (!scan) return null;

  const extraEntries = scan.extra && typeof scan.extra === 'object' ? Object.entries(scan.extra) : [];
  const actions = scanActions(scan.status);
  const agentSkills =
    Array.isArray(scan.agentSkills) && scan.agentSkills.length
      ? scan.agentSkills
      : (scan.agentSkillNames || []).map((name) => ({ name }));
  const postScripts =
    Array.isArray(scan.postScripts) && scan.postScripts.length
      ? scan.postScripts
      : scan.postScriptName
        ? [{ id: scan.postScriptId, name: scan.postScriptName, primary: true }]
        : [];
  const rateLimit = rateLimitPresentation(scan.reasoning);
  const providerAutoscale = providerCapacityAutoscalePresentation(scan.reasoning);
  const storageWarning = storageWarningPresentation(scan.reasoning);

  return (
    <div
      style={{
        position: 'relative',
        height: '100%',
        minHeight: 0,
        overflow: 'hidden',
      }}
    >
      <div
        style={{
          height: '100%',
          minWidth: 0,
          overflowY: 'auto',
          padding: '26px 30px',
        }}
      >
        <div
          style={{
            display: 'flex',
            alignItems: 'flex-start',
            justifyContent: 'space-between',
          }}
        >
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 11 }}>
              <span style={{ fontSize: 22, fontWeight: 600 }}>{scan.repoDisplay || scan.repoFull}</span>
              <span
                className="mono"
                style={{
                  fontSize: 9.5,
                  fontWeight: 600,
                  letterSpacing: '0.05em',
                  padding: '3px 7px',
                  borderRadius: 5,
                  color: scan.repoKind === 'local' ? 'var(--accent)' : 'var(--run)',
                  background: scan.repoKind === 'local' ? 'var(--accent-subtle)' : 'var(--run-bg)',
                }}
              >
                {(scan.repoKind || 'remote').toUpperCase()}
              </span>
              <StatusBadge status={scan.status} reasoning={scan.reasoning} size="sm" />
            </div>
            <div className="mono" style={{ fontSize: 12, color: 'var(--text-3)', marginTop: 7 }}>
              {scan.workflowName} · {scan.modelProvider ? `${scan.modelProvider} · ` : ''}
              {scan.model} · {scan.harness}
              {scan.thinkingEffort ? ` · ${scan.thinkingEffort}` : ''} ·{' '}
              {scan.repoKind === 'local'
                ? 'local snapshot'
                : scan.repoKind === 'web'
                  ? 'live target'
                  : `@${scan.commitShort}`}
            </div>
          </div>
          <div style={{ display: 'flex', gap: 8 }}>
            <Button
              variant="ghost"
              style={{ height: 32 }}
              to={duplicateScanPath(scan.id)}
              title="Create a new scan from this configuration"
            >
              Duplicate scan
            </Button>
            {actions.canDelete && (
              <Button variant="danger" style={{ height: 32 }} onClick={() => !busy && deleteScan()} disabled={busy}>
                Delete
              </Button>
            )}
            {actions.canPause && (
              <Button variant="subtle" style={{ height: 32 }} onClick={() => !busy && setStatus('paused')}>
                {busy ? '…' : 'Pause'}
              </Button>
            )}
            {actions.canStop && (
              <Button variant="danger" style={{ height: 32 }} onClick={() => !busy && setStatus('stopped')}>
                {busy ? '…' : actions.stopLabel}
              </Button>
            )}
            {actions.canResume && (
              <Button
                variant="primary"
                style={{ height: 32 }}
                onClick={() => !busy && setStatus('pending')}
                title="Continue from completed steps and retry failed work"
              >
                {busy ? '…' : 'Resume'}
              </Button>
            )}
          </div>
        </div>

        {actionError && (
          <div style={{ marginTop: 14 }}>
            <ErrorState error={actionError} />
          </div>
        )}

        {storageWarning && (
          <div
            style={{
              marginTop: 14,
              padding: '10px 12px',
              borderRadius: 8,
              color: 'var(--pend)',
              background: 'var(--pend-bg)',
              fontSize: 12.5,
              lineHeight: 1.45,
            }}
          >
            <strong>Low storage.</strong> {storageWarning.message}
          </div>
        )}

        {providerAutoscale && (
          <div
            style={{
              marginTop: 14,
              padding: '10px 12px',
              borderRadius: 8,
              color: 'var(--run)',
              background: 'var(--run-bg)',
              fontSize: 12.5,
            }}
          >
            <strong>Workers adjusted.</strong> {providerAutoscale.message}
          </div>
        )}

        {scan.status === 'rate_limited' && (
          <div
            style={{
              marginTop: 14,
              padding: '10px 12px',
              borderRadius: 8,
              color: 'var(--pend)',
              background: 'var(--pend-bg)',
              fontSize: 12.5,
            }}
          >
            {rateLimit.accountRelated ? (
              <Link to="/accounts" style={{ color: 'inherit', fontWeight: 600 }}>
                {rateLimit.label}.
              </Link>
            ) : (
              <strong>{rateLimit.label}.</strong>
            )}{' '}
            {rateLimit.message} {rateLimitRetryText(scan.reasoning)} Completed work is preserved.
            {rateLimit.accountRelated && (
              <div style={{ marginTop: 6 }}>
                <Link to="/accounts" style={{ color: 'inherit', fontWeight: 600 }}>
                  View usage and provider limits in Accounts
                </Link>
              </div>
            )}
          </div>
        )}

        {scan.status === 'stopped' && scan.reasoning?.code === 'job_limit_reached' && (
          <div
            style={{
              marginTop: 14,
              padding: '10px 12px',
              borderRadius: 8,
              color: 'var(--pend)',
              background: 'var(--pend-bg)',
              fontSize: 12.5,
            }}
          >
            This scan reached its {scan.reasoning.limit}-job limit after starting {scan.reasoning.used} jobs. Increase
            or remove the limit in Run config, then resume.
          </div>
        )}

        <div
          style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(120px, 1fr))',
            gap: 12,
            margin: '22px 0 24px',
          }}
        >
          <ScanStat label="Raw candidates" value={scan.rawCandidates ?? scan.findings} />
          <ScanStat label="Findings listed" value={scan.findings} color="var(--accent)" />
          <ScanStat label="Duplicates" value={scan.duplicateFindings ?? 0} />
          <ScanStat label="Post-scripts" value={postScripts.length} />
          <ScanStat label="Agent skills" value={scan.agentSkillCount || 0} />
          <ScanStat
            label={scan.repoKind === 'local' ? 'Revision' : scan.repoKind === 'web' ? 'Target' : 'Commit'}
            value={
              scan.repoKind === 'local'
                ? 'local snapshot'
                : scan.repoKind === 'web'
                  ? scan.targetDisplay || 'live target'
                  : scan.commitShort
            }
          />
        </div>

        {postScripts.length > 0 && <ConfiguredPostScripts postScripts={postScripts} />}

        <ScanRunSettings
          scan={scan}
          onSave={saveRunSettings}
          references={modelReferences}
          referencesLoading={modelReferencesLoading}
          referencesError={modelReferencesError}
          onRetryReferences={reloadModelReferences}
        />

        <ScanStatusPanel scan={scan} />

        {(scan.targetKind ?? 'repository') !== 'repository' && <ScanSurfacePanel scan={scan} />}

        {(scan.targetKind ?? 'repository') !== 'repository' && <ScanEvidencePanel scan={scan} />}

        {agentSkills.length > 0 && <ConfiguredAgentSkills agentSkills={agentSkills} />}

        {extraEntries.length > 0 && (
          <div
            style={{
              border: '1px solid var(--border)',
              borderRadius: 10,
              padding: '13px 15px',
              background: 'var(--surface)',
              marginBottom: 24,
            }}
          >
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: 12,
              }}
            >
              <div>
                <div
                  className="mono"
                  style={{
                    fontSize: 10,
                    letterSpacing: '0.05em',
                    color: 'var(--text-3)',
                    textTransform: 'uppercase',
                  }}
                >
                  Extras
                </div>
                <div
                  className="mono"
                  style={{
                    fontSize: 11.5,
                    color: 'var(--text-3)',
                    marginTop: 4,
                  }}
                >
                  {extraEntries.length} value
                  {extraEntries.length === 1 ? '' : 's'}
                </div>
              </div>
              <button
                type="button"
                aria-expanded={extrasOpen}
                aria-controls="scan-extra-values"
                onClick={() => setExtrasOpen((open) => !open)}
                style={{
                  height: 28,
                  padding: '0 10px',
                  borderRadius: 7,
                  border: '1px solid var(--border)',
                  background: 'var(--surface-2)',
                  color: 'var(--text-2)',
                  fontSize: 12.5,
                  cursor: 'pointer',
                }}
              >
                {extrasOpen ? 'Hide' : 'Show'}
              </button>
            </div>
            {extrasOpen && (
              <div
                id="scan-extra-values"
                style={{
                  display: 'grid',
                  gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))',
                  gap: 14,
                  maxHeight: 320,
                  overflowY: 'auto',
                  paddingRight: 4,
                  marginTop: 13,
                }}
              >
                {extraEntries.map(([k, v]) => (
                  <div key={k} style={{ minWidth: 0 }}>
                    <div className="mono" style={{ fontSize: 11.5, color: 'var(--text-3)' }}>
                      extra.{k}
                    </div>
                    <div
                      className="mono"
                      style={{
                        fontSize: 12.5,
                        color: 'var(--text)',
                        marginTop: 4,
                        whiteSpace: 'pre-wrap',
                        overflowWrap: 'anywhere',
                        lineHeight: 1.5,
                      }}
                    >
                      {formatExtraValue(v)}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {Array.isArray(scan.dependencies) && scan.dependencies.length > 0 && (
          <div
            style={{
              border: '1px solid var(--border)',
              borderRadius: 10,
              padding: '13px 15px',
              background: 'var(--surface)',
              marginBottom: 24,
            }}
          >
            <div
              className="mono"
              style={{
                fontSize: 10,
                letterSpacing: '0.05em',
                color: 'var(--text-3)',
                textTransform: 'uppercase',
                marginBottom: 8,
              }}
            >
              Dependencies
            </div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              {scan.dependencies.map((d, i) => (
                <div key={i} style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                  <span
                    className="mono"
                    style={{
                      fontSize: 9.5,
                      fontWeight: 600,
                      letterSpacing: '0.05em',
                      padding: '2px 6px',
                      borderRadius: 5,
                      flex: 'none',
                      color: d.kind === 'local' ? 'var(--accent)' : 'var(--run)',
                      background: d.kind === 'local' ? 'var(--accent-subtle)' : 'var(--run-bg)',
                    }}
                  >
                    {(d.kind || 'remote').toUpperCase()}
                  </span>
                  <span className="mono" style={{ fontSize: 12.5, color: 'var(--text)' }}>
                    {d.display || d.repoFull}
                  </span>
                  <span className="mono" style={{ fontSize: 11, color: 'var(--text-3)' }}>
                    {d.kind === 'remote' && d.commitSha ? `@${d.commitSha}` : 'local snapshot'}
                  </span>
                </div>
              ))}
            </div>
          </div>
        )}

        <div style={{ fontSize: 15, fontWeight: 600, marginBottom: 4 }}>Vulnerabilities</div>
        <div style={{ fontSize: 12.5, color: 'var(--text-2)', marginBottom: 14 }}>
          Ranked by the scan's severity ranker and enriched by post-scripts. Click a finding for the full trace.
        </div>

        {list.length > 0 && (
          <div className="finding-review-filter">
            <label htmlFor={reviewFilterId}>Review status</label>
            <select
              id={reviewFilterId}
              value={reviewFilter}
              onChange={(event) => {
                const next = new URLSearchParams(searchParams);
                if (event.target.value === 'all') next.delete('review');
                else next.set('review', event.target.value);
                setSearchParams(next, { replace: true });
              }}
            >
              <option value="all">All statuses</option>
              {REVIEW_STATUSES.map(({ value, label }) => (
                <option key={value} value={value}>
                  {label}
                </option>
              ))}
            </select>
          </div>
        )}

        {['completed', 'failed', 'stopped'].includes(scan.status) && (
          <a className="finding-review-download" href={api.scanReviewExportUrl(id)} download>
            Download review data
          </a>
        )}

        {reviewError && (
          <div
            role="alert"
            style={{
              color: 'var(--fail)',
              background: 'var(--fail-bg)',
              borderRadius: 8,
              padding: '9px 11px',
              marginBottom: 12,
              fontSize: 12.5,
            }}
          >
            Could not save the review change. The latest server value is being reloaded. {reviewError.message}
          </div>
        )}

        {vulnsLoading && !vulns ? (
          <Spinner label="Loading vulnerabilities…" />
        ) : vulnsError ? (
          <ErrorState error={vulnsError} onRetry={reloadVulns} />
        ) : filteredFindings.length === 0 ? (
          <div
            style={{
              border: '1px dashed var(--border)',
              borderRadius: 11,
              padding: '34px 18px',
              textAlign: 'center',
              color: 'var(--text-3)',
              fontSize: 13,
            }}
          >
            {list.length > 0
              ? 'No findings match this review status.'
              : scan.status === 'completed' || scan.status === 'stopped'
                ? 'No vulnerabilities were reported for this scan.'
                : 'Findings will appear here once the scan completes.'}
          </div>
        ) : (
          <div
            style={{
              border: '1px solid var(--border)',
              borderRadius: 11,
              overflow: 'hidden',
              background: 'var(--surface)',
            }}
          >
            <div
              className="scan-results-grid scan-results-header"
              style={{
                padding: '10px 16px',
                borderBottom: '1px solid var(--border-2)',
                background: 'var(--surface-2)',
              }}
            >
              <span
                className="mono"
                style={{
                  fontSize: 10,
                  letterSpacing: '0.05em',
                  color: 'var(--text-3)',
                  textTransform: 'uppercase',
                }}
              >
                Finding
              </span>
              <span
                className="mono"
                style={{
                  fontSize: 10,
                  letterSpacing: '0.05em',
                  color: 'var(--text-3)',
                  textTransform: 'uppercase',
                }}
              >
                Severity
              </span>
              <span
                className="mono"
                style={{
                  fontSize: 10,
                  letterSpacing: '0.05em',
                  color: 'var(--text-3)',
                  textTransform: 'uppercase',
                }}
              >
                Post
              </span>
              <span
                className="mono"
                style={{
                  fontSize: 10,
                  letterSpacing: '0.05em',
                  color: 'var(--text-3)',
                  textTransform: 'uppercase',
                }}
              >
                Type
              </span>
            </div>
            {findingPages.pageItems.map((v) => {
              const chips = extractChips(v);
              const interesting = v.interesting ?? null;
              const dot = interestingDot(interesting);
              const severity = findingSeverity(v);
              return (
                <div
                  key={v.id}
                  className="scan-results-grid"
                  style={{
                    position: 'relative',
                    padding: '14px 16px',
                    borderBottom: '1px solid var(--border-2)',
                    cursor: 'pointer',
                    // Row color is the interesting indicator: highlight when interesting,
                    // fade when explicitly not interesting, normal when unmarked.
                    background: interesting === 1 ? 'var(--accent-subtle)' : 'transparent',
                    opacity: interesting === 0 ? 0.5 : 1,
                  }}
                >
                  <CardLinkOverlay
                    to={`/scans/${id}/vulnerabilities/${v.id}${reviewSearch}`}
                    label={`Open finding ${v.rank}: ${v.summary}`}
                  />
                  <div
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: 12,
                      minWidth: 0,
                    }}
                  >
                    <span
                      onClick={(e) => cycleInteresting(v, e)}
                      title={dot.title}
                      style={{
                        position: 'relative',
                        zIndex: 2,
                        width: 18,
                        flex: 'none',
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'center',
                        cursor: 'pointer',
                      }}
                    >
                      <span
                        style={{
                          width: 10,
                          height: 10,
                          borderRadius: '50%',
                          background: dot.bg,
                          border: `1.5px solid ${dot.border}`,
                        }}
                      />
                    </span>
                    <span
                      className="mono"
                      style={{
                        fontSize: 11,
                        color: 'var(--text-3)',
                        width: 24,
                        flex: 'none',
                      }}
                    >
                      #{v.rank}
                    </span>
                    <div style={{ flex: 1, minWidth: 0 }}>
                      <div
                        title={v.summary}
                        style={{
                          fontWeight: 500,
                          fontSize: 13.5,
                          lineHeight: 1.35,
                          display: '-webkit-box',
                          WebkitLineClamp: 2,
                          WebkitBoxOrient: 'vertical',
                          overflow: 'hidden',
                        }}
                      >
                        {v.summary}
                      </div>
                      <div
                        className="mono"
                        style={{
                          fontSize: 11.5,
                          color: 'var(--text-3)',
                          marginTop: 4,
                          display: 'flex',
                          alignItems: 'center',
                          gap: 6,
                          minWidth: 0,
                        }}
                      >
                        <span
                          title={`${v.file_path}:${v.line}`}
                          style={{
                            whiteSpace: 'nowrap',
                            overflow: 'hidden',
                            textOverflow: 'ellipsis',
                          }}
                        >
                          {v.file_path}:{v.line}
                        </span>
                        {v.comments && v.comments.trim() && (
                          <span
                            title="Has a comment"
                            style={{
                              fontSize: 13,
                              color: 'var(--text-3)',
                              flex: 'none',
                            }}
                          >
                            ✎
                          </span>
                        )}
                      </div>
                      <span className="finding-review-status">{reviewStatusLabel(v.reviewStatus)}</span>
                    </div>
                  </div>
                  <div style={{ minWidth: 0 }}>
                    <span
                      className="mono"
                      title={severity || 'Unrated'}
                      style={{
                        display: 'inline-flex',
                        alignItems: 'center',
                        gap: 7,
                        maxWidth: '100%',
                        fontSize: 11,
                        fontWeight: 700,
                        padding: '4px 9px',
                        borderRadius: 6,
                        border: '1px solid var(--border)',
                        background: 'var(--surface-2)',
                        color: sevColor(severity),
                        textTransform: 'capitalize',
                        whiteSpace: 'nowrap',
                        overflow: 'hidden',
                        textOverflow: 'ellipsis',
                      }}
                    >
                      <span
                        aria-hidden="true"
                        style={{
                          width: 7,
                          height: 7,
                          borderRadius: 2,
                          flex: 'none',
                          background: sevColor(severity),
                        }}
                      />
                      {severity || 'Unrated'}
                    </span>
                  </div>
                  <ChipList chips={chips} fallback={postOutputSummary(v)} />
                  <div style={{ minWidth: 0 }}>
                    <span
                      className="mono"
                      title={v.vulnerability_type || 'finding'}
                      style={{
                        display: 'inline-block',
                        maxWidth: '100%',
                        fontSize: 11.5,
                        fontWeight: 700,
                        padding: '4px 10px',
                        borderRadius: 6,
                        border: '1px solid var(--border)',
                        background: 'var(--surface-2)',
                        color: 'var(--text-2)',
                        whiteSpace: 'nowrap',
                        overflow: 'hidden',
                        textOverflow: 'ellipsis',
                        verticalAlign: 'middle',
                      }}
                    >
                      {v.vulnerability_type || 'finding'}
                    </span>
                  </div>
                </div>
              );
            })}
            <Pagination
              {...findingPages}
              itemLabel="findings"
              style={{ padding: '0 16px 14px', borderTop: '1px solid var(--border-2)' }}
            />
          </div>
        )}
      </div>
    </div>
  );
}

function ScanRunSettings({ scan, onSave, references, referencesLoading, referencesError, onRetryReferences }) {
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState(null);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState(null);
  const current = runSettingsDraft(scan);
  const activeDraft = draft || current;
  const payload = draft ? runSettingsPayload(draft, current) : {};
  const dirty = Object.keys(payload).length > 0;
  const jobLimit = String(activeDraft.job_limit ?? '');
  const jobLimitValid =
    !jobLimit.trim() || (/^\d+$/.test(jobLimit.trim()) && Number(jobLimit) >= 1 && Number(jobLimit) <= 1_000_000);
  const valid =
    jobLimitValid && !!references && modelConfigurationIsValid(activeDraft, references.providers, references.catalog);
  useUnsavedChangesPrompt(editing && (dirty || saving));

  const open = () => {
    const currentDraft = runSettingsDraft(scan);
    const modelDraft = references
      ? modelConfigurationForCatalog(currentDraft, references.providers, references.catalog)
      : {};
    setDraft({ ...currentDraft, ...modelDraft, job_limit: currentDraft.job_limit ?? '' });
    setError(null);
    setEditing(true);
  };
  const cancel = () => {
    setEditing(false);
    setDraft(null);
    setError(null);
  };
  const save = async () => {
    if (!valid) {
      setError(
        jobLimitValid
          ? 'Choose a configured provider, available model, supported thinking effort, and compatible harness.'
          : 'Maximum model jobs must be a whole number from 1 to 1,000,000.'
      );
      return;
    }
    if (!dirty) {
      cancel();
      return;
    }
    setSaving(true);
    setError(null);
    try {
      await onSave(payload);
      setEditing(false);
      setDraft(null);
    } catch (e) {
      setError(formatApiError(e));
    } finally {
      setSaving(false);
    }
  };

  return (
    <div
      style={{
        border: '1px solid var(--border)',
        borderRadius: 10,
        padding: '13px 15px',
        background: 'var(--surface)',
        marginBottom: 24,
      }}
    >
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: 12,
          marginBottom: editing ? 13 : 0,
        }}
      >
        <div>
          <div
            className="mono"
            style={{
              fontSize: 10,
              letterSpacing: '0.05em',
              color: 'var(--text-3)',
              textTransform: 'uppercase',
            }}
          >
            Run config
          </div>
          {!editing && (
            <div className="mono" style={{ fontSize: 11.5, color: 'var(--text-3)', marginTop: 4 }}>
              {current.model_provider ? `${current.model_provider} · ` : ''}
              {current.model} · {current.harness}
              {current.thinking_effort ? ` · ${current.thinking_effort}` : ''}
            </div>
          )}
        </div>
        {editing ? (
          <div style={{ display: 'flex', gap: 8 }}>
            <Button
              variant="ghost"
              style={{ height: 30, padding: '0 12px', fontSize: 12.5 }}
              disabled={saving}
              onClick={cancel}
            >
              Cancel
            </Button>
            <Button
              variant="primary"
              style={{ height: 30, padding: '0 12px', fontSize: 12.5 }}
              disabled={saving || !valid || !dirty}
              onClick={save}
            >
              {saving ? 'Saving…' : 'Save'}
            </Button>
          </div>
        ) : (
          <Button
            variant="ghost"
            style={{ height: 30, padding: '0 12px', fontSize: 12.5 }}
            onClick={open}
            disabled={referencesLoading || !!referencesError || !references}
          >
            Edit
          </Button>
        )}
      </div>

      {editing ? (
        <>
          <ModelConfiguration
            value={activeDraft}
            onChange={(nextDraft) =>
              setDraft((currentDraft) => ({
                ...currentDraft,
                ...nextDraft,
                job_limit: nextDraft.job_limit ?? currentDraft.job_limit,
              }))
            }
            providers={references?.providers || []}
            catalog={references?.catalog || {}}
            catalogError={referencesError}
            disabled={saving}
          />
          <label style={{ display: 'block', maxWidth: 280, marginTop: 13 }}>
            <span
              className="mono"
              style={{
                display: 'block',
                fontSize: 10,
                color: 'var(--text-3)',
                marginBottom: 6,
              }}
            >
              MAXIMUM MODEL JOBS · OPTIONAL
            </span>
            <input
              className="mono"
              type="number"
              min="1"
              max="1000000"
              step="1"
              placeholder="unlimited"
              value={activeDraft.job_limit ?? ''}
              disabled={saving}
              onChange={(event) =>
                setDraft((currentDraft) => ({
                  ...currentDraft,
                  job_limit: event.target.value,
                }))
              }
              style={{
                width: '100%',
                height: 36,
                padding: '0 10px',
                borderRadius: 7,
                border: `1px solid ${jobLimitValid ? 'var(--border)' : 'var(--fail)'}`,
                background: 'var(--surface)',
                color: 'var(--text)',
              }}
            />
            <span
              style={{
                display: 'block',
                fontSize: 11,
                color: 'var(--text-3)',
                marginTop: 6,
                lineHeight: 1.4,
              }}
            >
              {scan.jobsStarted || 0} logical jobs started. Internal retries do not consume extra jobs.
            </span>
          </label>
          {error && (
            <div className="mono" style={{ fontSize: 11.5, color: 'var(--fail)', marginTop: 10 }}>
              {error}
            </div>
          )}
        </>
      ) : referencesError ? (
        <div style={{ marginTop: 10 }}>
          <ErrorState error={referencesError} onRetry={onRetryReferences} />
        </div>
      ) : (
        <div
          style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))',
            gap: 12,
            marginTop: 13,
          }}
        >
          <RuntimeSetting label="model" value={current.model} />
          <RuntimeSetting label="model_provider" value={current.model_provider || '—'} />
          <RuntimeSetting label="thinking_effort" value={current.thinking_effort || '—'} />
          <RuntimeSetting label="harness" value={current.harness} />
          <RuntimeSetting
            label="model jobs"
            value={`${scan.jobsStarted || 0} / ${scan.jobLimit == null ? 'unlimited' : scan.jobLimit}`}
          />
        </div>
      )}
    </div>
  );
}

function runSettingsDraft(scan) {
  return {
    model: scan.model || '',
    model_provider: scan.modelProvider || 'openrouter',
    thinking_effort: scan.thinkingEffort || 'medium',
    harness: scan.harness || 'codex',
    job_limit: scan.jobLimit == null ? '' : `${scan.jobLimit}`,
  };
}

function runSettingsPayload(draft, current) {
  const payload = {};
  const model = String(draft.model ?? '').trim();
  if (model !== current.model) payload.model = model;
  if (draft.model_provider !== current.model_provider) payload.model_provider = draft.model_provider;
  if (draft.thinking_effort !== current.thinking_effort) payload.thinking_effort = draft.thinking_effort;
  if (draft.harness !== current.harness) payload.harness = draft.harness;
  const jobLimit = String(draft.job_limit ?? '');
  if (jobLimit !== current.job_limit) payload.jobLimit = jobLimit.trim() ? Number(jobLimit) : null;
  return payload;
}

function formatApiError(error) {
  if (error instanceof ApiError && error.errors?.length) {
    return error.errors.map((e) => `${e.field}: ${e.message}`).join(' · ');
  }
  return error?.message || 'Failed to save run config.';
}

function RuntimeSetting({ label, value }) {
  return (
    <div style={{ minWidth: 0 }}>
      <div
        className="mono"
        style={{
          fontSize: 10,
          letterSpacing: '0.05em',
          color: 'var(--text-3)',
          textTransform: 'uppercase',
        }}
      >
        {label}
      </div>
      <div
        className="mono"
        title={value}
        style={{
          fontSize: 12.5,
          color: 'var(--text)',
          marginTop: 5,
          whiteSpace: 'nowrap',
          overflow: 'hidden',
          textOverflow: 'ellipsis',
        }}
      >
        {value}
      </div>
    </div>
  );
}

function scanErrorTimestamp(error) {
  for (const value of [error?.updatedAt, error?.insertedAt]) {
    if (!value) continue;
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) continue;
    return {
      dateTime: date.toISOString(),
      label: new Intl.DateTimeFormat(undefined, {
        dateStyle: 'medium',
        timeStyle: 'medium',
      }).format(date),
    };
  }
  return null;
}

export function ScanStatusPanel({ scan }) {
  const summary = scan.statusSummary || {};
  const rateLimited = scan.status === 'rate_limited';
  const isWebTarget = (scan.targetKind ?? 'repository') !== 'repository';
  const { data: campaignProgress } = useFetch(
    () => (isWebTarget ? api.scanTasks(scan.id) : Promise.resolve(null)),
    [scan.id, isWebTarget],
    { pollMs: isWebTarget ? 5000 : 0 }
  );
  const completedLineages = summary.completedStepLineages ?? summary.stepCompletedAttempts ?? 0;
  const expectedLineages = summary.expectedStepLineages ?? summary.stepAttempts ?? 0;
  const stubLineages = summary.stubStepLineages || 0;
  const resolvedLineages = completedLineages + stubLineages;
  const deepCampaignCounts = campaignProgress?.deepCounts || {};
  const discoveryCounts = campaignProgress?.discoveryCounts || {};
  const browserProgress = campaignProgress?.browser;
  const leadAgentState = campaignProgress?.campaign?.agentState || {};
  const leadAgentMode = leadAgentState.mode === 'lead_agent';
  const leadAgentEvents = Array.isArray(campaignProgress?.agentEvents) ? campaignProgress.agentEvents : [];
  const campaignTaskCount = campaignProgress?.deepTaskCount || 0;
  const targetProfile = campaignProgress?.campaign?.targetProfile || {};
  const subdomainInventory = targetProfile.subdomain_candidate_inventory || {};
  const subdomainCandidates = Array.isArray(targetProfile.subdomain_candidates)
    ? targetProfile.subdomain_candidates
    : [];
  const campaignCounters = campaignProgress?.campaign?.counters || {};
  const inputTokens = Number(campaignCounters.input_tokens) || 0;
  const outputTokens = Number(campaignCounters.output_tokens) || 0;
  const modelUsageLabel =
    inputTokens + outputTokens > 0 ? `${inputTokens} input / ${outputTokens} output tokens` : 'token usage unavailable';
  const reportedModelCost = campaignCounters.provider_reported_cost_usd;
  const modelCostLabel =
    reportedModelCost !== null && reportedModelCost !== undefined && Number.isFinite(Number(reportedModelCost))
      ? `$${Number(campaignCounters.provider_reported_cost_usd).toFixed(4)} provider reported`
      : 'provider cost unavailable';
  const reconTimeline = Array.isArray(targetProfile.recon_timeline) ? targetProfile.recon_timeline : [];
  const reconRun = targetProfile.recon_run || {};
  const policyBlockedCampaignTasks = deepCampaignCounts.blocked_by_policy || 0;
  const campaignCompletedChecks = (deepCampaignCounts.done || 0) + (deepCampaignCounts.no_signal || 0);
  const campaignRunning = deepCampaignCounts.running || 0;
  const groupedRouteCount = deepCampaignCounts.grouped || 0;
  const campaignNotTested =
    (deepCampaignCounts.pending || 0) +
    (deepCampaignCounts.failed || 0) +
    (deepCampaignCounts.skipped || 0) +
    (deepCampaignCounts.blocked_by_scope || 0) +
    (deepCampaignCounts.blocked_by_policy || 0);
  const discoveryTaskCount = campaignProgress?.discoveryTaskCount || 0;
  const discoveryAttempted = (discoveryCounts.done || 0) + (discoveryCounts.no_signal || 0);
  const campaignValue = leadAgentMode
    ? `${leadAgentState.status || campaignProgress?.campaign?.state || 'starting'} · turn ${leadAgentState.turn || 0}`
    : campaignTaskCount
      ? `${campaignCompletedChecks}/${campaignTaskCount} campaign tasks with recorded outcomes`
      : discoveryTaskCount
        ? `Discovery ${discoveryAttempted}/${discoveryTaskCount}`
        : campaignProgress?.campaign?.phase || 'mapping';
  const campaignDetail = leadAgentMode
    ? `${campaignCounters.requests || 0} scoped requests · ${campaignCounters.findings || 0} candidate findings · ${campaignCounters.model_calls || 0} model calls · ${modelUsageLabel} · ${modelCostLabel} · ${campaignProgress?.migratedTaskCount || 0} unfinished legacy rows archived · ${leadAgentEvents.length} recent audit events`
    : campaignTaskCount || discoveryTaskCount
      ? `${campaignNotTested} tasks pending, failed, skipped, or blocked · ${campaignRunning} running · ${deepCampaignCounts.no_signal || 0} tasks reported no finding · ${deepCampaignCounts.failed || 0} failed · ${policyBlockedCampaignTasks} policy blocked · ${groupedRouteCount} grouped routes lack individual outcomes · discovery ${discoveryAttempted}/${discoveryTaskCount} complete · ${campaignProgress?.campaign?.counters?.model_calls || 0} model calls`
      : '';
  const scopedRequestBudget = campaignProgress?.campaign?.requestBudget;
  const activeJobs = summary.activeJobs || [];
  const completedSteps = summary.completedSteps || [];
  const recentErrors = summary.recentErrors || [];
  const cyberBlockError = recentErrors.find((error) => error.knownError?.key === 'openai_cyber_access_blocked');
  const currentFailedAttempts = summary.currentFailedAttempts ?? summary.failedAttempts ?? 0;
  const blockedAttemptCount = (summary.blockedAttempts || 0) + policyBlockedCampaignTasks;
  const [expandedErrorIds, setExpandedErrorIds] = useState(() => new Set());
  const toggleError = (id) => {
    setExpandedErrorIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };
  if (!activeJobs.length && !recentErrors.length && !summary.totalAttempts && !campaignProgress) return null;

  return (
    <div
      style={{
        border: '1px solid var(--border)',
        borderRadius: 10,
        padding: '13px 15px',
        background: 'var(--surface)',
        marginBottom: 24,
      }}
    >
      <div
        style={{
          display: 'flex',
          alignItems: 'flex-start',
          justifyContent: 'space-between',
          gap: 16,
        }}
      >
        <div>
          <div
            className="mono"
            style={{
              fontSize: 10,
              letterSpacing: '0.05em',
              color: 'var(--text-3)',
              textTransform: 'uppercase',
            }}
          >
            Status
          </div>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 14, marginTop: 8 }}>
            {!isWebTarget && <RuntimeMetric label="Workflow steps" value={`${resolvedLineages}/${expectedLineages}`} />}
            {!isWebTarget && stubLineages > 0 && <RuntimeMetric label="No-op" value={stubLineages} />}
            {isWebTarget && campaignProgress && <RuntimeMetric label="Campaign" value={campaignValue} />}
            <RuntimeMetric label="Attempts" value={summary.totalAttempts || 0} />
            <RuntimeMetric label="Running" value={summary.runningAttempts || 0} color="var(--run)" />
            {blockedAttemptCount > 0 && (
              <RuntimeMetric label="Blocked branches" value={blockedAttemptCount} color="var(--pend)" />
            )}
            <RuntimeMetric
              label={rateLimited ? 'Attempt errors' : 'Failed'}
              value={currentFailedAttempts}
              color={currentFailedAttempts ? (rateLimited ? 'var(--pend)' : 'var(--fail)') : 'var(--text)'}
            />
            <RuntimeMetric label="Post" value={`${summary.postCompletedAttempts || 0}/${summary.postAttempts || 0}`} />
          </div>
          {isWebTarget && campaignDetail && (
            <div className="mono" style={{ fontSize: 10.5, color: 'var(--text-3)', marginTop: 6 }}>
              {campaignDetail}
            </div>
          )}
          {isWebTarget && scopedRequestBudget?.limit !== null && scopedRequestBudget?.limit !== undefined && (
            <div
              className="mono"
              title={scopedRequestBudget.unit}
              style={{ fontSize: 10.5, color: 'var(--text-3)', marginTop: 5 }}
            >
              Scope budget: {scopedRequestBudget.used || 0}/{scopedRequestBudget.limit} units ·{' '}
              {scopedRequestBudget.remaining || 0} remaining. Units include proxied requests and bounded DNS candidate
              lookups; HTTPS CONNECT tunnels can carry multiple requests.
            </div>
          )}
          {isWebTarget && !leadAgentMode && campaignProgress?.routeCoverage && (
            <div className="mono" style={{ fontSize: 10.5, color: 'var(--text-3)', marginTop: 5 }}>
              Route/class/role cells: {campaignProgress.routeCoverage.totalCells} total ·{' '}
              {campaignProgress.routeCoverage.modelReportedReviewed} agent-reported no-lead ·{' '}
              {campaignProgress.routeCoverage.modelReportedCandidates} agent-reported candidate ·{' '}
              {campaignProgress.routeCoverage.notTested} not tested · {campaignProgress.routeCoverage.blocked} blocked.{' '}
              Agent-reported review is not independently verified network activity.
            </div>
          )}
        </div>
        {summary.progress && (
          <div style={{ minWidth: 160, flex: '0 0 220px' }}>
            <div
              className="mono"
              style={{
                fontSize: 11.5,
                color: 'var(--text-3)',
                marginBottom: 7,
              }}
            >
              {summary.progressLabel || 'progress'}
            </div>
            <div
              style={{
                height: 6,
                background: 'var(--surface-2)',
                borderRadius: 4,
                overflow: 'hidden',
              }}
            >
              <div
                style={{
                  height: '100%',
                  width: summary.progress,
                  background: 'var(--run)',
                }}
              />
            </div>
          </div>
        )}
      </div>

      {scan.status === 'paused' && cyberBlockError && (
        <div
          role="status"
          style={{
            marginTop: 12,
            padding: '10px 12px',
            borderRadius: 8,
            color: 'var(--pend)',
            background: 'var(--pend-bg)',
            fontSize: 12.5,
            lineHeight: 1.5,
          }}
        >
          <strong>Paused on a model safety refusal.</strong> Completed work is preserved. Open·kritt does not retry an
          explicit policy refusal on another model. Request approved cyber access, then resume this scan.
          {(cyberBlockError.knownError.fixLinks || []).map((link) => (
            <div key={`${link.label}-${link.url}`} style={{ marginTop: 5 }}>
              <a href={link.url} target="_blank" rel="noreferrer" style={{ color: 'inherit', fontWeight: 600 }}>
                {link.label}
              </a>
            </div>
          ))}
        </div>
      )}

      {isWebTarget && browserProgress && (
        <div style={{ marginTop: 12, padding: 10, borderRadius: 8, background: 'var(--surface-2)' }}>
          <div className="mono" style={{ fontSize: 10.5, color: 'var(--text-2)' }}>
            Browser · {browserProgress.provider} {browserProgress.providerState} · Box{' '}
            {browserProgress.boxEnabled ? 'enabled' : `blocked: ${browserProgress.scopeGate?.state || 'scope gate'}`}
          </div>
          <div style={{ marginTop: 4, fontSize: 10.5, color: 'var(--text-3)' }}>
            {browserProgress.scopeGate?.reason}
          </div>
          {browserProgress.pauseReason && (
            <div style={{ marginTop: 5, fontSize: 10.5, color: 'var(--pend)' }}>
              Scan pause/stop reason: {browserProgress.pauseReason}
            </div>
          )}
          {(browserProgress.authResults || []).length > 0 && (
            <div style={{ marginTop: 5, fontSize: 10.5, color: 'var(--text-3)' }}>
              Authentication:{' '}
              {browserProgress.authResults.map((result) => `${result.label}: ${result.status}`).join(' · ')}
            </div>
          )}
        </div>
      )}

      {isWebTarget && leadAgentMode && (
        <div style={{ marginTop: 12, padding: 10, borderRadius: 8, background: 'var(--surface-2)' }}>
          <div className="mono" style={{ fontSize: 10.5, color: 'var(--text-2)' }}>
            Lead agent · {leadAgentState.status || campaignProgress?.campaign?.state || 'starting'}
            {leadAgentState.last_focus ? ` · Focus: ${leadAgentState.last_focus}` : ''}
          </div>
          <div className="mono" style={{ marginTop: 4, fontSize: 10, color: 'var(--text-3)' }}>
            Selected model stays pinned · checkpoint {leadAgentState.checkpoint ? 'saved' : 'pending'}
            {leadAgentState.sessionResumable ? ' · resumable session available' : ' · checkpoint-only resume'}
            {campaignProgress?.campaign?.budget?.time_budget_seconds
              ? ` · time window ${leadAgentState.budgetWindowSeconds || 0}s / ${campaignProgress.campaign.budget.time_budget_seconds}s`
              : ''}
          </div>
          {leadAgentEvents.length > 0 && (
            <details style={{ marginTop: 7 }}>
              <summary className="mono" style={{ fontSize: 10.5, color: 'var(--text-2)', cursor: 'pointer' }}>
                Hunt audit · {leadAgentEvents.length} recent events
              </summary>
              <div
                style={{
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 5,
                  marginTop: 7,
                  maxHeight: 300,
                  overflowY: 'auto',
                }}
              >
                {[...leadAgentEvents].reverse().map((event) => (
                  <div
                    key={event.id}
                    style={{ border: '1px solid var(--border)', borderRadius: 6, padding: '6px 8px' }}
                  >
                    <div className="mono" style={{ fontSize: 9.5, color: 'var(--text-3)' }}>
                      {event.type} · {event.state} · {event.branchId || 'lead'}
                    </div>
                    <div style={{ marginTop: 3, fontSize: 11, overflowWrap: 'anywhere' }}>{event.summary}</div>
                  </div>
                ))}
              </div>
            </details>
          )}
          {(leadAgentState.routeDispositions || []).length > 0 && (
            <details style={{ marginTop: 7 }}>
              <summary className="mono" style={{ fontSize: 10.5, color: 'var(--text-2)', cursor: 'pointer' }}>
                Route dispositions · {leadAgentState.routeDispositions.length} recent
              </summary>
              <div
                style={{
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 4,
                  marginTop: 7,
                  maxHeight: 260,
                  overflowY: 'auto',
                }}
              >
                {[...leadAgentState.routeDispositions].reverse().map((route, index) => (
                  <div
                    key={`${route.turn}:${route.route}:${index}`}
                    className="mono"
                    style={{ fontSize: 9.5, lineHeight: 1.5 }}
                  >
                    <span style={{ color: route.status === 'tested' ? 'var(--run)' : 'var(--text-3)' }}>
                      {route.status}
                    </span>
                    {' · '}
                    {route.route}
                    {route.summary ? ` · ${route.summary}` : ''}
                  </div>
                ))}
              </div>
            </details>
          )}
          {(leadAgentState.branchResults || []).length > 0 && (
            <details style={{ marginTop: 7 }}>
              <summary className="mono" style={{ fontSize: 10.5, color: 'var(--text-2)', cursor: 'pointer' }}>
                Delegated branches · {leadAgentState.branchResults.length} recorded
                {(leadAgentState.pendingDelegations || []).length
                  ? ` · ${leadAgentState.pendingDelegations.length} queued`
                  : ''}
              </summary>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 5, marginTop: 7 }}>
                {[...leadAgentState.branchResults].reverse().map((branch) => (
                  <div
                    key={branch.branchId}
                    style={{ border: '1px solid var(--border)', borderRadius: 6, padding: '6px 8px' }}
                  >
                    <div
                      className="mono"
                      style={{ fontSize: 9.5, color: branch.state === 'completed' ? 'var(--run)' : 'var(--pend)' }}
                    >
                      {branch.state} · {branch.branchId} · {branch.requestCount || 0} requests
                    </div>
                    <div style={{ marginTop: 3, fontSize: 11 }}>{branch.focus}</div>
                    {branch.summary && (
                      <div style={{ marginTop: 2, color: 'var(--text-3)', fontSize: 10.5 }}>{branch.summary}</div>
                    )}
                  </div>
                ))}
                {(leadAgentState.pendingDelegations || []).map((branch) => (
                  <div key={branch.branchId} className="mono" style={{ fontSize: 9.5, color: 'var(--pend)' }}>
                    queued · {branch.branchId} · {branch.focus}
                  </div>
                ))}
              </div>
            </details>
          )}
        </div>
      )}

      {isWebTarget && Object.keys(targetProfile).length > 0 && (
        <div style={{ marginTop: 13, padding: 10, borderRadius: 8, background: 'var(--surface-2)' }}>
          <div className="mono" style={{ fontSize: 10, color: 'var(--text-3)', textTransform: 'uppercase' }}>
            Target intelligence · {campaignProgress?.campaign?.phase || 'discovering'}
          </div>
          {targetProfile.runtime_build && (
            <>
              <div className="mono" style={{ marginTop: 4, fontSize: 9.5, color: 'var(--text-3)' }}>
                PAH build {targetProfile.runtime_build.version || 'unknown'} ·{' '}
                {targetProfile.runtime_build.build_id || 'unknown'} · schema{' '}
                {targetProfile.runtime_build.schema_version || 'unknown'} · runner{' '}
                {targetProfile.runtime_build.engine_image || 'unknown'} · scope{' '}
                {targetProfile.runtime_build.scope_sidecar_image || 'unknown'}
              </div>
              <details style={{ marginTop: 4, color: 'var(--text-3)' }}>
                <summary className="mono" style={{ fontSize: 9.5, cursor: 'pointer' }}>
                  Service image IDs
                </summary>
                <div className="mono" style={{ fontSize: 9.5, lineHeight: 1.6, overflowWrap: 'anywhere' }}>
                  {[
                    ['engine', targetProfile.runtime_build.engine_image_digest],
                    ['web runner', targetProfile.runtime_build.web_runner_image_digest],
                    ['backend', targetProfile.runtime_build.backend_image_digest],
                    ['frontend', targetProfile.runtime_build.frontend_image_digest],
                    ['executor', targetProfile.runtime_build.executor_image_digest],
                  ].map(
                    ([name, digest]) =>
                      digest &&
                      digest !== 'unknown' && (
                        <div key={name}>
                          {name}: {digest}
                        </div>
                      )
                  )}
                </div>
              </details>
            </>
          )}
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, marginTop: 7 }}>
            {(targetProfile.technologies || []).map((item) => (
              <span
                key={item.name}
                className="mono"
                title={(item.evidence || []).map((e) => e.source).join(', ')}
                style={{ border: '1px solid var(--border)', borderRadius: 6, padding: '3px 7px', fontSize: 10.5 }}
              >
                {item.name} · {Math.round((item.confidence || 0) * 100)}%
              </span>
            ))}
            {(targetProfile.workflow_hints || []).map((hint) => (
              <span key={hint} className="mono" style={{ color: 'var(--text-3)', fontSize: 10.5, padding: '3px 4px' }}>
                {hint}
              </span>
            ))}
          </div>
          {targetProfile.surface_counts && (
            <div className="mono" style={{ marginTop: 6, fontSize: 10.5, color: 'var(--text-3)' }}>
              {targetProfile.surface_counts.hosts || 0} hosts · {targetProfile.surface_counts.routes || 0} routes ·{' '}
              {targetProfile.surface_counts.api_routes || 0} API routes ·{' '}
              {targetProfile.surface_counts.authenticated_routes || 0} authenticated routes
              {targetProfile.surface_counts.context_routes_imported
                ? ` · ${targetProfile.surface_counts.context_routes_imported} context routes imported`
                : ''}
              {targetProfile.surface_counts.context_routes_excluded
                ? ` · ${targetProfile.surface_counts.context_routes_excluded} context routes excluded by scope`
                : ''}
            </div>
          )}
          {(targetProfile.workflow_transitions || []).length > 0 && (
            <details style={{ marginTop: 7, color: 'var(--text-3)' }}>
              <summary className="mono" style={{ fontSize: 10.5, cursor: 'pointer' }}>
                Workflow map · {targetProfile.workflow_transitions.length} scoped links, forms, and browser requests
              </summary>
              <div style={{ marginTop: 5, maxHeight: 220, overflowY: 'auto' }}>
                {targetProfile.workflow_transitions.map((transition, index) => (
                  <div
                    key={`${transition.auth_profile || 'none'}:${transition.kind}:${transition.from_url}:${transition.to_url}:${index}`}
                    className="mono"
                    style={{ fontSize: 9.5, lineHeight: 1.6, overflowWrap: 'anywhere' }}
                  >
                    {transition.kind?.replaceAll('_', ' ') || 'transition'} · {transition.method || 'GET'}
                    {transition.role ? ` · ${transition.role}` : ''}: {transition.from_url} → {transition.to_url}
                  </div>
                ))}
                {targetProfile.workflow_transitions.length > 100 && (
                  <div className="mono" style={{ fontSize: 9.5 }}>
                    Showing 100 of {targetProfile.workflow_transitions.length} transitions.
                  </div>
                )}
              </div>
            </details>
          )}
          {targetProfile.browser_controller && (
            <div className="mono" style={{ marginTop: 5, fontSize: 10.5, color: 'var(--text-3)' }}>
              Login controller · {targetProfile.browser_controller.calls || 0} model calls ·{' '}
              {targetProfile.browser_controller.failures || 0} failed ·{' '}
              {targetProfile.browser_controller.input_tokens || 0} input tokens ·{' '}
              {targetProfile.browser_controller.output_tokens || 0} output tokens
              {targetProfile.browser_controller.last_error_code
                ? ` · last error ${targetProfile.browser_controller.last_error_code}`
                : ''}
            </div>
          )}
          {targetProfile.autonomous_deepening && (
            <div className="mono" style={{ marginTop: 5, fontSize: 10.5, color: 'var(--text-3)' }}>
              Autonomous deepening · {targetProfile.autonomous_deepening.rounds || 0} rounds ·{' '}
              {targetProfile.autonomous_deepening.tasks_requeued || 0} tasks revisited
            </div>
          )}
          {targetProfile.phase_outcomes && (
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 5, marginTop: 7 }}>
              {Object.entries(targetProfile.phase_outcomes).map(([phase, outcome]) => (
                <span
                  key={phase}
                  className="mono"
                  title={JSON.stringify(outcome)}
                  style={{
                    border: '1px solid var(--border)',
                    borderRadius: 6,
                    padding: '3px 6px',
                    fontSize: 10,
                    color:
                      outcome.state === 'complete'
                        ? 'var(--run)'
                        : outcome.state === 'partial'
                          ? 'var(--pend)'
                          : outcome.state === 'not_configured' ||
                              outcome.state === 'not_applicable' ||
                              outcome.state === 'no_observations' ||
                              outcome.state === 'skipped'
                            ? 'var(--text-3)'
                            : 'var(--fail)',
                  }}
                >
                  {phase.replaceAll('_', ' ')}: {outcome.state}
                </span>
              ))}
            </div>
          )}
          {(reconTimeline.length > 0 || reconRun.state) && (
            <div
              style={{
                marginTop: 10,
                borderTop: '1px solid var(--border)',
                paddingTop: 8,
              }}
            >
              <div className="mono" style={{ fontSize: 10, color: 'var(--text-3)', textTransform: 'uppercase' }}>
                Recon timeline
                {reconRun.state ? ` · ${reconRun.state}` : ''}
                {reconRun.attempts ? ` · attempt ${reconRun.attempts}` : ''}
              </div>
              {reconTimeline.length > 0 ? (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 5, marginTop: 7 }}>
                  {reconTimeline.map((entry, index) => (
                    <div
                      key={`${entry.stage || 'stage'}-${index}`}
                      style={{
                        display: 'grid',
                        gridTemplateColumns: 'minmax(120px, 1fr) auto',
                        gap: '3px 10px',
                        borderLeft: '2px solid var(--border)',
                        paddingLeft: 8,
                        fontSize: 10.5,
                      }}
                    >
                      <span style={{ color: 'var(--text-2)' }}>
                        {(entry.stage || 'recon stage').replaceAll('_', ' ')}
                      </span>
                      <span
                        className="mono"
                        style={{
                          color:
                            entry.state === 'complete' || entry.state === 'observed'
                              ? 'var(--run)'
                              : entry.state === 'running'
                                ? 'var(--accent)'
                                : entry.state === 'partial'
                                  ? 'var(--pend)'
                                  : ['not_applicable', 'not_configured', 'no_observations', 'skipped'].includes(
                                        entry.state
                                      )
                                    ? 'var(--text-3)'
                                    : 'var(--fail)',
                        }}
                      >
                        {entry.state || 'pending'}
                      </span>
                      <span style={{ color: 'var(--text-3)', gridColumn: '1 / -1' }}>
                        {entry.hosts != null || entry.targets != null ? `${entry.hosts ?? entry.targets} hosts · ` : ''}
                        {entry.attackable_hosts != null ? `${entry.attackable_hosts} attackable · ` : ''}
                        {entry.wildcard_roots != null ? `${entry.wildcard_roots} wildcard roots · ` : ''}
                        {entry.protected_urls != null ? `${entry.protected_urls} protected URLs · ` : ''}
                        {entry.excluded_paths != null ? `${entry.excluded_paths} excluded paths · ` : ''}
                        {entry.identities != null ? `${entry.identities} test identities · ` : ''}
                        {entry.controlled_objects != null ? `${entry.controlled_objects} controlled objects · ` : ''}
                        {entry.operator_context_files != null ? `${entry.operator_context_files} context files · ` : ''}
                        {entry.scope_mode ? `scope ${entry.scope_mode} · ` : ''}
                        {entry.allow_destructive != null
                          ? `state-changing methods ${entry.allow_destructive ? 'allowed' : 'not allowed'} · `
                          : ''}
                        {entry.rate_limit_rps != null ? `${entry.rate_limit_rps} requests/sec · ` : ''}
                        {entry.program_rules ? `program rules ${entry.program_rules} · ` : ''}
                        {entry.prior_findings != null ? `prior findings ${entry.prior_findings} · ` : ''}
                        {entry.routes != null ? `${entry.routes} routes · ` : ''}
                        {entry.tasks != null ? `${entry.tasks} campaign tasks · ` : ''}
                        {entry.new_tasks != null ? `${entry.new_tasks} tasks added/refreshed · ` : ''}
                        {entry.scripts != null ? `${entry.scripts} client scripts/workers · ` : ''}
                        {entry.source_maps != null ? `${entry.source_maps} source maps · ` : ''}
                        {entry.manifests != null ? `${entry.manifests} manifests · ` : ''}
                        {entry.route_references != null
                          ? `${entry.route_references} static route/request references · `
                          : ''}
                        {entry.external_origins != null
                          ? `${entry.external_origins} external origins referenced · `
                          : ''}
                        {entry.product_hypotheses != null
                          ? `${entry.product_hypotheses} inferred product relationships · `
                          : ''}
                        {entry.fingerprinted_hosts != null ? `${entry.fingerprinted_hosts} hosts fingerprinted · ` : ''}
                        {entry.completed_checks != null ? `${entry.completed_checks} check outcomes recorded · ` : ''}
                        {entry.checked_routes != null ? `${entry.checked_routes} routes reviewed · ` : ''}
                        {entry.route_candidates != null ? `${entry.route_candidates} route candidates · ` : ''}
                        {entry.not_tested_routes != null ? `${entry.not_tested_routes} routes not tested · ` : ''}
                        {entry.blocked_routes != null ? `${entry.blocked_routes} routes blocked · ` : ''}
                        {entry.confirmed_findings != null ? `${entry.confirmed_findings} confirmed findings · ` : ''}
                        {entry.unverified_candidates != null
                          ? `${entry.unverified_candidates} unverified/rejected candidates · `
                          : ''}
                        {entry.pending_checks != null ? `${entry.pending_checks} checks pending · ` : ''}
                        {entry.failed_checks != null ? `${entry.failed_checks} checks failed · ` : ''}
                        {entry.blocked_checks != null ? `${entry.blocked_checks} checks blocked · ` : ''}
                        {entry.skipped_checks != null ? `${entry.skipped_checks} checks skipped · ` : ''}
                        {entry.coverage_outcome ? `coverage ${entry.coverage_outcome} · ` : ''}
                        {entry.flows != null ? `${entry.flows} login flows · ` : ''}
                        {entry.source_counts && Object.keys(entry.source_counts).length
                          ? `sources ${Object.entries(entry.source_counts)
                              .map(([source, count]) => `${source} ${count}`)
                              .join(', ')} · `
                          : ''}
                        {entry.reason || ''}
                        {entry.duration_ms != null ? ` · ${Math.round(entry.duration_ms / 1000)}s` : ''}
                        {entry.exit_code != null ? ` · exit ${entry.exit_code}` : ''}
                        {entry.attempts != null ? ` · ${entry.attempts} attempts` : ''}
                        {entry.failures != null ? ` · ${entry.failures} failures` : ''}
                        {entry.diagnostics != null ? ` · ${entry.diagnostics} diagnostics` : ''}
                        {entry.updated_at ? ` · ${new Date(entry.updated_at).toLocaleString()}` : ''}
                      </span>
                      {entry.sources && Object.keys(entry.sources).length > 0 && (
                        <details style={{ gridColumn: '1 / -1', color: 'var(--text-3)' }}>
                          <summary style={{ cursor: 'pointer' }}>
                            Source outcomes ·{' '}
                            {Object.entries(entry.sources)
                              .map(([name, source]) => `${name} ${source.state || 'unknown'}`)
                              .join(' · ')}
                          </summary>
                          <div style={{ display: 'grid', gap: 4, marginTop: 5 }}>
                            {Object.entries(entry.sources).map(([name, source]) => (
                              <div key={name}>
                                <strong>{name}</strong>
                                {source.exit_code != null ? ` · exit ${source.exit_code}` : ''}
                                {source.duration_ms != null ? ` · ${Math.round(source.duration_ms / 1000)}s` : ''}
                                {source.attempts != null ? ` · ${source.attempts} attempts` : ''}
                                {source.output_file_lines != null ? ` · ${source.output_file_lines} file lines` : ''}
                                {source.stdout_lines != null ? ` · ${source.stdout_lines} stdout lines` : ''}
                                {source.parsed_hosts != null ? ` · ${source.parsed_hosts} parsed hosts` : ''}
                                {source.accepted_in_scope_hosts != null
                                  ? ` · ${source.accepted_in_scope_hosts} accepted in-scope`
                                  : ''}
                                {source.accepted_urls != null ? ` · ${source.accepted_urls} accepted URLs` : ''}
                                {source.reason || source.error ? ` · ${source.reason || source.error}` : ''}
                              </div>
                            ))}
                          </div>
                        </details>
                      )}
                    </div>
                  ))}
                </div>
              ) : (
                <div className="mono" style={{ color: 'var(--text-3)', fontSize: 10.5, marginTop: 5 }}>
                  Recon has not emitted a phase checkpoint yet.
                </div>
              )}
            </div>
          )}
          {targetProfile.recon && (
            <div
              className="mono"
              title={JSON.stringify(targetProfile.recon)}
              style={{ marginTop: 6, fontSize: 10.5, color: 'var(--text-3)', lineHeight: 1.5 }}
            >
              Recon · wildcard roots: {(targetProfile.recon.wildcard_roots || []).join(', ') || 'none'} ·{' '}
              {targetProfile.recon.discovered_in_scope_hosts || 0} authorized subdomains ·{' '}
              {targetProfile.recon.excluded_discovered_hosts || 0} discoveries filtered by scope
              {Object.keys(targetProfile.recon.tools || {}).length > 0 && (
                <>
                  {' · '}
                  {Object.entries(targetProfile.recon.tools)
                    .map(([name, result]) => `${name}: ${result.state}`)
                    .join(' · ')}
                </>
              )}
            </div>
          )}
          {subdomainCandidates.length > 0 && (
            <details style={{ marginTop: 7 }}>
              <summary className="mono" style={{ fontSize: 10.5, color: 'var(--text-2)', cursor: 'pointer' }}>
                Wildcard subdomain candidates · {subdomainInventory.candidate_count ?? subdomainCandidates.length}{' '}
                generated · {subdomainInventory.distinct_services || 0} distinct services · cap{' '}
                {subdomainInventory.generation_limit || 'default'} · {subdomainInventory.wordlist?.valid_labels || 0}{' '}
                local labels ({subdomainInventory.wordlist?.state || 'unknown'})
              </summary>
              <div className="mono" style={{ marginTop: 5, maxHeight: 220, overflowY: 'auto', fontSize: 9.5 }}>
                {subdomainCandidates.map((candidate) => (
                  <div
                    key={`${candidate.host}:${candidate.source}`}
                    style={{ padding: '3px 0', overflowWrap: 'anywhere' }}
                  >
                    <span style={{ color: candidate.state === 'distinct_service' ? 'var(--run)' : 'var(--text-2)' }}>
                      {candidate.state || 'unknown'}
                    </span>{' '}
                    {candidate.host}
                    {candidate.source ? ` · ${candidate.source}` : ''}
                    {candidate.reason ? ` · ${candidate.reason}` : ''}
                  </div>
                ))}
                {subdomainCandidates.length < Number(subdomainInventory.candidate_count || 0) && (
                  <div style={{ color: 'var(--text-3)', marginTop: 4 }}>
                    Showing {subdomainCandidates.length} of {subdomainInventory.candidate_count} candidates. The
                    complete list is in {subdomainInventory.candidate_artifact || 'the recon artifact'}.
                  </div>
                )}
                {subdomainInventory.budget && (
                  <div style={{ color: 'var(--text-3)', marginTop: 4 }}>
                    Probe budget: {subdomainInventory.budget.state || 'unknown'} ·{' '}
                    {subdomainInventory.dns_reserved_names || 0} DNS reservations ·{' '}
                    {subdomainInventory.http_probed_candidates || 0} HTTP-probed hosts
                    {subdomainInventory.budget.reason ? ` · ${subdomainInventory.budget.reason}` : ''}
                  </div>
                )}
                <div style={{ color: 'var(--text-3)', marginTop: 4 }}>
                  Guessed names and certificate names remain candidates until scoped DNS, TLS, and HTTP evidence
                  supports a distinct service.
                </div>
              </div>
            </details>
          )}
          {(targetProfile.certificate_name_candidates || []).length > 0 && (
            <details style={{ marginTop: 5 }}>
              <summary className="mono" style={{ fontSize: 10.5, color: 'var(--text-2)', cursor: 'pointer' }}>
                Certificate DNS names · {targetProfile.certificate_name_candidates.length} observed
              </summary>
              <div className="mono" style={{ marginTop: 5, maxHeight: 150, overflowY: 'auto', fontSize: 9.5 }}>
                {targetProfile.certificate_name_candidates.map((candidate) => (
                  <div
                    key={`${candidate.name}:${(candidate.observed_on || []).join(',')}`}
                    style={{ padding: '2px 0', overflowWrap: 'anywhere' }}
                  >
                    {candidate.state} · {candidate.name}
                    {(candidate.observed_on || []).length
                      ? ` · observed on ${(candidate.observed_on || []).join(', ')}`
                      : ''}
                  </div>
                ))}
              </div>
            </details>
          )}
          {(targetProfile.auth_results || []).length > 0 && (
            <div style={{ marginTop: 7, fontSize: 11 }}>
              {(targetProfile.auth_results || []).map((result) => (
                <span
                  key={`${result.label}:${(result.hosts || []).join(',')}`}
                  style={{ marginRight: 10, color: result.status === 'authenticated' ? 'var(--run)' : 'var(--pend)' }}
                >
                  {result.label}
                  {result.role ? ` · ${result.role}` : ''}: {result.status}
                  {(result.hosts || []).length > 0 ? ` · ${(result.hosts || []).join(', ')}` : ''}
                </span>
              ))}
            </div>
          )}
          {(targetProfile.auth_profile_preflight || []).length > 0 && (
            <div className="mono" style={{ marginTop: 6, fontSize: 10.5, color: 'var(--text-3)' }}>
              Auth profile and login state:{' '}
              {targetProfile.auth_profile_preflight
                .map((profile) => {
                  const mailbox = profile.mailbox?.status ? ` · OTP inbox ${profile.mailbox.status}` : '';
                  const credentialState =
                    profile.kind === 'form'
                      ? profile.status === 'ready'
                        ? 'test identity credentials ready'
                        : `test identity credentials ${profile.status}`
                      : profile.status === 'ready'
                        ? 'auth material ready'
                        : `auth material ${profile.status}`;
                  const loginStateLabels = {
                    authenticated: 'confirmed',
                    login_not_found: 'not detected; configure the website login URL',
                    browser_controller_unavailable: 'browser automation unavailable',
                    login_step_requires_review: 'login needs operator input',
                    cookie_consent_required: 'cookie consent needs handling',
                    invalid_credentials: 'rejected by target',
                    not_attempted: 'not attempted',
                  };
                  const login = profile.login_status
                    ? ` · website login ${loginStateLabels[profile.login_status] || profile.login_status.replaceAll('_', ' ')}`
                    : '';
                  const error = profile.error ? ` · ${profile.error}` : '';
                  return `${profile.role || profile.label}: ${credentialState}${login}${mailbox}${error}`;
                })
                .join(' | ')}
            </div>
          )}
          {(targetProfile.mailbox_preflight || []).length > 0 && (
            <div className="mono" style={{ marginTop: 5, fontSize: 10.5, color: 'var(--text-3)' }}>
              Mailbox checks:{' '}
              {targetProfile.mailbox_preflight
                .map((mailbox) => {
                  const details = [mailbox.provider, mailbox.status, mailbox.message].filter(Boolean);
                  return details.join(' · ');
                })
                .join(' | ')}
            </div>
          )}
          {(targetProfile.auth_origins || []).length > 0 && (
            <div className="mono" style={{ marginTop: 6, fontSize: 10.5, color: 'var(--text-3)' }}>
              Auth-only redirects: {(targetProfile.auth_origins || []).join(', ')}
            </div>
          )}
          {targetProfile.coverage_outcome === 'partial' && (
            <div role="status" style={{ marginTop: 8, fontSize: 11, color: 'var(--pend)', fontWeight: 650 }}>
              Partial coverage — queued work has an outcome, but listed branches were not verified as tested.
            </div>
          )}
          {(targetProfile.coverage_gaps || []).length > 0 && (
            <div style={{ marginTop: 6, fontSize: 10.5, color: 'var(--pend)' }}>
              Coverage gaps: {(targetProfile.coverage_gaps || []).join(' · ')}
            </div>
          )}
        </div>
      )}

      {activeJobs.length > 0 && (
        <div style={{ marginTop: 14, display: 'flex', flexWrap: 'wrap', gap: 8 }}>
          {activeJobs.map((job) => (
            <span
              key={job.id}
              className="mono"
              style={{
                display: 'inline-flex',
                gap: 6,
                alignItems: 'center',
                maxWidth: '100%',
                padding: '4px 8px',
                borderRadius: 7,
                background: 'var(--run-bg)',
                color: 'var(--run)',
                fontSize: 11.5,
              }}
            >
              <span>{job.phaseLabel}</span>
              <span
                style={{
                  color: 'var(--text-2)',
                  overflow: 'hidden',
                  textOverflow: 'ellipsis',
                  whiteSpace: 'nowrap',
                }}
              >
                {job.title}
              </span>
            </span>
          ))}
        </div>
      )}

      {completedSteps.length > 0 && (
        <div style={{ marginTop: 15 }}>
          <div
            className="mono"
            style={{
              fontSize: 10,
              letterSpacing: '0.05em',
              color: 'var(--text-3)',
              textTransform: 'uppercase',
              marginBottom: 8,
            }}
          >
            Completed steps
          </div>
          <div style={{ display: 'grid', gap: 6 }}>
            {completedSteps.map((step) => (
              <div
                key={step.id}
                className="mono"
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  gap: 8,
                  padding: '6px 10px',
                  borderRadius: 7,
                  background: 'var(--surface-2)',
                  fontSize: 11.5,
                }}
              >
                <span style={{ color: 'var(--text-3)', whiteSpace: 'nowrap' }}>{step.phaseLabel}</span>
                <span
                  style={{ color: 'var(--text)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}
                >
                  {step.title}
                </span>
                {step.summaryMessage && (
                  <span style={{ color: 'var(--text-3)', marginLeft: 'auto', whiteSpace: 'nowrap' }}>
                    {step.summaryMessage}
                  </span>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      {recentErrors.length > 0 && (
        <div style={{ marginTop: 15, display: 'grid', gap: 8 }}>
          {recentErrors.slice(0, 5).map((err) => {
            const expanded = expandedErrorIds.has(err.id);
            const previousRun = Boolean(err.previousRun);
            const policyBlocked = err.phase === 'blocked_by_policy';
            const branchBlocked = err.status === 'blocked';
            const timestamp = scanErrorTimestamp(err);
            return (
              <div
                key={err.id}
                style={{
                  border: `1px solid ${previousRun ? 'var(--border-2)' : branchBlocked ? 'var(--pend-bg)' : 'var(--fail-bg)'}`,
                  borderRadius: 8,
                  padding: '9px 10px',
                  background: previousRun ? 'var(--surface-2)' : branchBlocked ? 'var(--pend-bg)' : 'var(--fail-bg)',
                }}
              >
                <div
                  className="mono"
                  style={{
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'center',
                    flexWrap: 'wrap',
                    gap: 12,
                    fontSize: 11,
                    color: previousRun || branchBlocked ? 'var(--text-3)' : 'var(--fail)',
                    marginBottom: 6,
                  }}
                >
                  <span
                    style={{
                      minWidth: 0,
                      overflow: 'hidden',
                      textOverflow: 'ellipsis',
                      whiteSpace: 'nowrap',
                    }}
                  >
                    {previousRun ? 'Previous run · ' : ''}
                    {err.source} · {err.title}
                  </span>
                  <span
                    style={{
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: 8,
                      flexWrap: 'wrap',
                      justifyContent: 'flex-end',
                      flex: 'none',
                    }}
                  >
                    {timestamp && (
                      <time
                        dateTime={timestamp.dateTime}
                        title={`Error occurred ${timestamp.label}`}
                        style={{ color: 'var(--text-3)', whiteSpace: 'nowrap' }}
                      >
                        {timestamp.label}
                      </time>
                    )}
                    <span>{policyBlocked ? 'Blocked by provider policy' : err.phaseLabel}</span>
                    <button
                      type="button"
                      onClick={() => toggleError(err.id)}
                      style={{
                        height: 24,
                        padding: '0 8px',
                        borderRadius: 6,
                        border: '1px solid var(--border)',
                        background: 'var(--surface)',
                        color: 'var(--text-2)',
                        fontSize: 11.5,
                        cursor: 'pointer',
                      }}
                    >
                      {expanded ? 'Hide' : 'Show'}
                    </button>
                  </span>
                </div>
                {!previousRun && err.knownError && <KnownErrorBadge knownError={err.knownError} />}
                <ExpandableErrorMessage message={err.message} expanded={expanded} />
                {!previousRun && <ErrorFixLinks knownError={err.knownError} />}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

// Post-script chips: any result key prefixed "_chip_" becomes a chip. The label is
// the key without the prefix; the value is shown below it. Capped at MAX_CHIPS.
const CHIP_PREFIX = '_chip_';
const MAX_CHIPS = 3;

function chipValue(value) {
  if (value === null || value === undefined) return '—';
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  if (typeof value === 'object') return JSON.stringify(value);
  return String(value);
}

// Pull "_chip_*" keys from the primary post-script answer + every enrichment result.
function extractChips(vuln) {
  const sources = [];
  if (vuln.postScriptAnswer && typeof vuln.postScriptAnswer === 'object') sources.push(vuln.postScriptAnswer);
  for (const e of vuln.enrichments || []) if (e?.result && typeof e.result === 'object') sources.push(e.result);

  const chips = [];
  const seen = new Set();
  for (const result of sources) {
    for (const [key, value] of Object.entries(result)) {
      if (!key.startsWith(CHIP_PREFIX)) continue;
      const label = key.slice(CHIP_PREFIX.length);
      if (!label || seen.has(label)) continue;
      seen.add(label);
      chips.push({ label, value: chipValue(value) });
    }
  }
  return chips;
}

function ChipList({ chips, fallback }) {
  if (!chips.length && !fallback)
    return (
      <span className="mono" style={{ fontSize: 11.5, color: 'var(--text-3)' }}>
        —
      </span>
    );
  const shown = chips.length ? chips.slice(0, MAX_CHIPS) : [fallback];
  const extra = chips.length ? chips.length - shown.length : 0;
  const hiddenLabels = chips
    .slice(MAX_CHIPS)
    .map((c) => c.label)
    .join(', ');
  return (
    <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, minWidth: 0 }}>
      {shown.map((c, i) => (
        <div
          key={i}
          title={`${c.label}: ${c.value}`}
          style={{
            display: 'inline-flex',
            flexDirection: 'column',
            padding: '3px 9px',
            borderRadius: 8,
            border: '1px solid var(--border)',
            background: 'var(--surface-2)',
            maxWidth: 150,
            minWidth: 0,
          }}
        >
          <span
            className="mono"
            style={{
              fontSize: 8.5,
              letterSpacing: '0.04em',
              textTransform: 'uppercase',
              color: 'var(--text-3)',
              whiteSpace: 'nowrap',
              overflow: 'hidden',
              textOverflow: 'ellipsis',
              lineHeight: 1.45,
            }}
          >
            {c.label.replaceAll('_', ' ')}
          </span>
          <span
            style={{
              fontSize: 11.5,
              fontWeight: 600,
              color: 'var(--text)',
              whiteSpace: 'nowrap',
              overflow: 'hidden',
              textOverflow: 'ellipsis',
              lineHeight: 1.35,
            }}
          >
            {c.value}
          </span>
        </div>
      ))}
      {extra > 0 && (
        <span
          title={`${extra} more: ${hiddenLabels}`}
          className="mono"
          style={{
            display: 'inline-flex',
            alignItems: 'center',
            fontSize: 11,
            fontWeight: 600,
            color: 'var(--text-2)',
            background: 'var(--surface-2)',
            border: '1px solid var(--border)',
            borderRadius: 8,
            padding: '0 9px',
          }}
        >
          +{extra}
        </span>
      )}
    </div>
  );
}

function ExpandableErrorMessage({ message, expanded }) {
  return (
    <div
      className="mono"
      style={{
        fontSize: 11.5,
        color: 'var(--text-2)',
        lineHeight: 1.45,
        whiteSpace: 'pre-wrap',
        overflowWrap: 'anywhere',
        ...(expanded
          ? { maxHeight: 240, overflowY: 'auto', paddingRight: 4 }
          : {
              display: '-webkit-box',
              WebkitLineClamp: 3,
              WebkitBoxOrient: 'vertical',
              overflow: 'hidden',
            }),
      }}
    >
      <LinkifiedText text={message} />
    </div>
  );
}

function KnownErrorBadge({ knownError }) {
  if (!knownError?.title) return null;
  return (
    <span
      className="mono"
      style={{
        display: 'inline-flex',
        marginBottom: 6,
        padding: '2px 7px',
        borderRadius: 999,
        border: '1px solid var(--fail)',
        background: 'var(--surface)',
        color: 'var(--fail)',
        fontSize: 10.5,
      }}
    >
      {knownError.title}
    </span>
  );
}

function ErrorFixLinks({ knownError }) {
  const links = knownError?.fixLinks || [];
  if (!links.length) return null;
  return (
    <div
      className="mono"
      style={{
        display: 'flex',
        flexWrap: 'wrap',
        gap: 8,
        marginTop: 7,
        fontSize: 11,
      }}
    >
      {links.map((link) =>
        link.internal || link.url?.startsWith('/') ? (
          <Link
            key={`${link.label}-${link.url}`}
            to={link.url}
            style={{
              color: 'var(--accent)',
              textDecoration: 'none',
              borderBottom: '1px solid var(--accent)',
            }}
          >
            {link.label || link.url}
          </Link>
        ) : (
          <a
            key={`${link.label}-${link.url}`}
            href={link.url}
            target="_blank"
            rel="noreferrer"
            style={{
              color: 'var(--accent)',
              textDecoration: 'none',
              borderBottom: '1px solid var(--accent)',
            }}
          >
            {link.label || link.url}
          </a>
        )
      )}
    </div>
  );
}

function RuntimeMetric({ label, value, color = 'var(--text)' }) {
  return (
    <div>
      <div
        className="mono"
        style={{
          fontSize: 10,
          letterSpacing: '0.05em',
          color: 'var(--text-3)',
          textTransform: 'uppercase',
        }}
      >
        {label}
      </div>
      <div style={{ fontSize: 17, fontWeight: 600, marginTop: 3, color }}>{value}</div>
    </div>
  );
}

// Left dot toggle for the 3-state interesting flag (1 / 0 / null). Clicking cycles
// it; the row background reflects the same state more prominently.
function interestingDot(intr) {
  const v = intr ?? null;
  if (v === 1)
    return {
      bg: 'var(--accent)',
      border: 'var(--accent)',
      title: 'Interesting — click to change',
    };
  if (v === 0)
    return {
      bg: 'var(--text-3)',
      border: 'var(--text-3)',
      title: 'Not interesting — click to change',
    };
  return {
    bg: 'transparent',
    border: 'var(--border)',
    title: 'Unmarked — click to flag',
  };
}

function ScanStat({ label, value, color = 'var(--text)' }) {
  return (
    <div
      style={{
        border: '1px solid var(--border)',
        borderRadius: 10,
        padding: '13px 15px',
        background: 'var(--surface)',
      }}
    >
      <div
        className="mono"
        style={{
          fontSize: 10,
          letterSpacing: '0.05em',
          color: 'var(--text-3)',
          textTransform: 'uppercase',
        }}
      >
        {label}
      </div>
      <div style={{ fontSize: 22, fontWeight: 600, marginTop: 6, color }}>{value}</div>
    </div>
  );
}

function ConfiguredPostScripts({ postScripts }) {
  const postScriptPages = usePagination(postScripts, { pageSize: 10 });

  return (
    <div
      style={{
        border: '1px solid var(--border)',
        borderRadius: 10,
        padding: '13px 15px',
        background: 'var(--surface)',
        marginBottom: 24,
      }}
    >
      <div
        className="mono"
        style={{
          fontSize: 10,
          letterSpacing: '0.05em',
          color: 'var(--text-3)',
          textTransform: 'uppercase',
          marginBottom: 8,
        }}
      >
        Configured post-scripts
      </div>
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 7 }}>
        {postScriptPages.pageItems.map((postScript) => (
          <span
            key={postScript.id || postScript.name}
            className="mono"
            style={{
              fontSize: 11,
              color: postScript.primary ? 'var(--accent)' : 'var(--text-2)',
              background: 'var(--surface-2)',
              border: '1px solid var(--border-2)',
              borderRadius: 6,
              padding: '3px 8px',
            }}
          >
            {postScript.name}
            {postScript.primary ? ' · primary' : ''}
          </span>
        ))}
      </div>
      <Pagination {...postScriptPages} itemLabel="post-scripts" compact />
    </div>
  );
}

function ConfiguredAgentSkills({ agentSkills }) {
  const skillPages = usePagination(agentSkills, { pageSize: 10 });

  return (
    <div
      style={{
        border: '1px solid var(--border)',
        borderRadius: 10,
        padding: '13px 15px',
        background: 'var(--surface)',
        marginBottom: 24,
      }}
    >
      <div
        className="mono"
        style={{
          fontSize: 10,
          letterSpacing: '0.05em',
          color: 'var(--text-3)',
          textTransform: 'uppercase',
          marginBottom: 8,
        }}
      >
        Agent skills
      </div>
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 7 }}>
        {skillPages.pageItems.map((skill) =>
          skill.sourceUrl ? (
            <a
              key={skill.id || skill.name}
              href={skill.sourceUrl}
              target="_blank"
              rel="noreferrer"
              className="mono"
              style={{
                fontSize: 11,
                color: 'var(--accent)',
                background: 'var(--surface-2)',
                border: '1px solid var(--border-2)',
                borderRadius: 6,
                padding: '3px 8px',
                textDecoration: 'none',
              }}
            >
              {skill.name}
            </a>
          ) : (
            <span
              key={skill.id || skill.name}
              className="mono"
              style={{
                fontSize: 11,
                color: 'var(--text-2)',
                background: 'var(--surface-2)',
                border: '1px solid var(--border-2)',
                borderRadius: 6,
                padding: '3px 8px',
              }}
            >
              {skill.name}
            </span>
          )
        )}
      </div>
      <Pagination {...skillPages} itemLabel="skills" compact />
    </div>
  );
}

const SCOPE_STATE_LABELS = {
  attackable: 'Attackable',
  visit_only: 'Allow visit',
  auth_only: 'Auth only',
  blocked: 'Blocked',
  candidate: 'Candidate',
};

function campaignTaskStateLabel(
  state,
  vulnClass,
  representativeState,
  vulnerabilityId,
  diagnosticCode,
  findingValidations = []
) {
  if (state === 'done' && vulnClass === 'surface_discovery') return 'mapped';
  if (state === 'done') {
    if (!vulnerabilityId) return 'completed';
    return findingValidations.includes('confirmed')
      ? 'verified finding recorded'
      : findingValidations.includes('signal')
        ? 'unverified candidate recorded'
        : 'candidate recorded · unverified';
  }
  if (state === 'grouped' && !['done', 'no_signal'].includes(representativeState)) return 'not tested';
  if (state === 'grouped') return 'batched; route result not separate';
  if (state === 'blocked_by_policy' && /auth|identity|session|login/i.test(String(diagnosticCode || '')))
    return 'blocked by authentication';
  return (
    {
      pending: 'not tested',
      migrated: 'archived when lead agent took control',
      running: 'running',
      no_signal: 'no candidate returned',
      skipped: 'skipped',
      failed: 'failed',
      blocked_by_scope: 'blocked by scope',
      blocked_by_policy: 'blocked by provider policy',
      grouped: 'grouped',
    }[state] ||
    state ||
    'unknown'
  );
}

function InvestigationGraphPanel({ graph }) {
  const [expanded, setExpanded] = useState(false);
  const nodesById = new Map(graph.nodes.map((node) => [node.id, node]));
  const nodeKinds = Object.entries(graph.counts).filter(([kind]) => kind !== 'relationships');
  const inferredEdges = graph.edges.filter((edge) => ['inferred', 'static_reference'].includes(edge.state)).length;
  const observedEdges = graph.edges.filter((edge) => ['observed', 'linked', 'captured'].includes(edge.state)).length;
  const configuredEdges = graph.edges.filter((edge) => edge.state === 'configured').length;
  const outcomeEdges = graph.edges.length - inferredEdges - observedEdges - configuredEdges;

  return (
    <details
      onToggle={(event) => setExpanded(event.currentTarget.open)}
      style={{ marginTop: 14, border: '1px solid var(--border)', borderRadius: 8, padding: '9px 10px' }}
    >
      <summary className="mono" style={{ cursor: 'pointer', fontSize: 10.5, color: 'var(--text-2)' }}>
        Investigation graph · {graph.nodes.length} records · {observedEdges} observed · {configuredEdges} configured ·{' '}
        {inferredEdges} inferred/static leads · {outcomeEdges} task outcomes
      </summary>
      <div style={{ marginTop: 9 }}>
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 5 }}>
          {nodeKinds.map(([kind, count]) => (
            <span
              key={kind}
              className="mono"
              style={{ border: '1px solid var(--border)', borderRadius: 5, padding: '3px 6px', fontSize: 9.5 }}
            >
              {kind.replaceAll('_', ' ')} · {count}
            </span>
          ))}
        </div>
        <div style={{ fontSize: 10.5, color: 'var(--text-3)', marginTop: 7 }}>
          Observed facts and inferred relationships are labeled separately. Static JavaScript references are route
          leads; they do not claim a runtime request. Identity-provider redirects remain visit-only.
        </div>
        {expanded &&
          (graph.edges.length ? (
            <div style={{ marginTop: 8, maxHeight: 340, overflow: 'auto', borderTop: '1px solid var(--border)' }}>
              {graph.edges.map((edge, index) => {
                const from = nodesById.get(edge.from);
                const to = nodesById.get(edge.to);
                const inferred = ['inferred', 'static_reference'].includes(edge.state);
                const stateColor = inferred
                  ? 'var(--pend)'
                  : edge.state === 'configured'
                    ? 'var(--accent)'
                    : ['observed', 'linked', 'captured'].includes(edge.state)
                      ? 'var(--run)'
                      : 'var(--text-3)';
                return (
                  <div
                    key={`${edge.from}:${edge.relation}:${edge.to}:${index}`}
                    className="mono"
                    style={{
                      display: 'grid',
                      gridTemplateColumns: 'minmax(0, 1fr) auto',
                      gap: '2px 10px',
                      padding: '6px 2px',
                      borderBottom: '1px solid var(--border)',
                      fontSize: 9.5,
                    }}
                  >
                    <span style={{ overflowWrap: 'anywhere' }}>
                      {from?.label || edge.from} → {edge.relation.replaceAll('_', ' ')} → {to?.label || edge.to}
                    </span>
                    <span style={{ color: stateColor }}>
                      {edge.state} · {Math.round((edge.confidence || 0) * 100)}%
                    </span>
                    <span style={{ gridColumn: '1 / -1', color: 'var(--text-3)', overflowWrap: 'anywhere' }}>
                      {edge.basis || 'No basis recorded'}
                    </span>
                  </div>
                );
              })}
            </div>
          ) : (
            <div className="mono" style={{ marginTop: 8, color: 'var(--text-3)', fontSize: 10 }}>
              Recon has not linked any records yet.
            </div>
          ))}
      </div>
    </details>
  );
}

function ScanSurfacePanel({ scan }) {
  const editable = ['pending', 'queued'].includes(scan.status);
  const [savingHost, setSavingHost] = useState(null);
  const [saveError, setSaveError] = useState(null);
  const [budgetDraft, setBudgetDraft] = useState({ requests: '', minutes: '' });
  const [savingBudget, setSavingBudget] = useState(false);
  const [budgetError, setBudgetError] = useState(null);
  const [editingAuth, setEditingAuth] = useState(false);
  const [authDraft, setAuthDraft] = useState([]);
  const [savingAuth, setSavingAuth] = useState(false);
  const [authError, setAuthError] = useState(null);
  const authDraftValid = Object.keys(validateAuthProfiles(authDraft)).length === 0;
  const { data, loading, error, setData } = useFetch(
    () =>
      Promise.all([api.scanSurface(scan.id), api.scanTasks(scan.id)]).then(([surface, tasks]) => ({ surface, tasks })),
    [scan.id],
    { pollMs: 5000 }
  );
  const investigationGraph = useMemo(() => buildWebInvestigationGraph(data?.surface || {}, data?.tasks || {}), [data]);
  const currentMaxTotalRequests = data?.surface?.scopePolicy?.max_total_requests;
  const currentMaxDurationSeconds = data?.surface?.scopePolicy?.max_duration_seconds;
  useEffect(() => {
    setBudgetDraft({
      requests: Number.isInteger(currentMaxTotalRequests) ? String(currentMaxTotalRequests) : '',
      minutes: Number.isInteger(currentMaxDurationSeconds) ? String(Math.ceil(currentMaxDurationSeconds / 60)) : '',
    });
  }, [currentMaxTotalRequests, currentMaxDurationSeconds]);
  const editableAuth =
    editable ||
    scan.status === 'paused' ||
    (scan.status === 'completed' && data?.surface?.targetProfile?.coverage_outcome === 'partial');

  const updateHostState = async (host, state) => {
    if (!data || savingHost) return;
    const policy = data.surface.scopePolicy || {};
    const hosts = (data.surface.targets || []).map((target) => ({
      value: target.value,
      state: target.value === host ? state : target.state,
      source: target.source,
    }));
    setSavingHost(host);
    setSaveError(null);
    try {
      const updated = await api.updateScanScope(scan.id, {
        mode: policy.mode || 'standard',
        hosts,
        protected_urls: policy.protected_urls || [],
        rate_limit_rps: policy.rate_limit_rps ?? 5,
        allow_private: policy.allow_private ?? false,
        allow_destructive: policy.allow_destructive ?? false,
      });
      setData((prev) =>
        prev
          ? {
              ...prev,
              surface: { ...prev.surface, scopePolicy: updated.scopePolicy, targets: updated.targets },
            }
          : prev
      );
    } catch (e) {
      setSaveError(e.message);
    } finally {
      setSavingHost(null);
    }
  };

  const startAuthEdit = () => {
    if (!data) return;
    setAuthDraft(authProfilesFromApi(data.surface.authProfiles || []));
    setAuthError(null);
    setEditingAuth(true);
  };

  const saveAuthProfiles = async () => {
    if (!authDraftValid || savingAuth) return;
    setSavingAuth(true);
    setAuthError(null);
    try {
      const updated = await api.updateScanAuthProfiles(scan.id, {
        auth_profiles: authProfilesPayload(authDraft),
      });
      setData((prev) => (prev ? { ...prev, surface: { ...prev.surface, authProfiles: updated.authProfiles } } : prev));
      setEditingAuth(false);
    } catch (e) {
      setAuthError(e.message);
    } finally {
      setSavingAuth(false);
    }
  };

  const saveBudgetExtension = async () => {
    if (!data || savingBudget) return;
    const policy = data.surface.scopePolicy || {};
    const changes = {};
    const requestLimit = Number(budgetDraft.requests);
    const durationSeconds = Number(budgetDraft.minutes) * 60;
    if (budgetDraft.requests.trim() && Number.isInteger(requestLimit) && requestLimit > policy.max_total_requests) {
      changes.max_total_requests = requestLimit;
    }
    if (
      budgetDraft.minutes.trim() &&
      Number.isInteger(durationSeconds) &&
      durationSeconds > policy.max_duration_seconds
    ) {
      changes.max_duration_seconds = durationSeconds;
    }
    if (!Object.keys(changes).length) {
      setBudgetError('Enter a higher request limit or duration to extend this paused scan.');
      return;
    }
    setSavingBudget(true);
    setBudgetError(null);
    try {
      const updated = await api.updateScanBudget(scan.id, changes);
      setData((prev) => (prev ? { ...prev, surface: { ...prev.surface, scopePolicy: updated.scopePolicy } } : prev));
    } catch (e) {
      setBudgetError(e.message);
    } finally {
      setSavingBudget(false);
    }
  };

  if (loading && !data) {
    return (
      <div style={{ marginBottom: 24 }}>
        <Spinner />
      </div>
    );
  }
  if (error) {
    return (
      <div style={{ marginBottom: 24 }}>
        <ErrorState error={error} />
      </div>
    );
  }
  if (!data) return null;

  const { surface, tasks } = data;
  const counts = tasks.counts || {};
  const targets = surface.targets || [];
  const endpoints = surface.endpoints || [];
  const attackable = targets.filter((target) => target.state === 'attackable').length;
  const taskList = tasks.tasks || [];

  return (
    <div
      style={{
        border: '1px solid var(--border)',
        borderRadius: 10,
        padding: '15px 17px',
        background: 'var(--surface)',
        marginBottom: 24,
      }}
    >
      <div style={{ display: 'flex', alignItems: 'baseline', justifyContent: 'space-between', gap: 12 }}>
        <div>
          <div
            className="mono"
            style={{ fontSize: 10, letterSpacing: '0.05em', color: 'var(--text-3)', textTransform: 'uppercase' }}
          >
            Attack surface
          </div>
          <div style={{ fontSize: 11.5, color: 'var(--text-3)', marginTop: 4 }}>
            {targets.length} host{targets.length === 1 ? '' : 's'} · {attackable} attackable · {endpoints.length}{' '}
            endpoint
            {endpoints.length === 1 ? '' : 's'}
            {!editable && ' · scope frozen once the scan started'}
          </div>
        </div>
        <div className="mono" style={{ fontSize: 11, color: 'var(--text-3)' }}>
          {['pending', 'running', 'done', 'no_signal', 'skipped']
            .map((state) => (counts[state] ? `${counts[state]} ${state.replace('_', ' ')}` : null))
            .filter(Boolean)
            .join(' · ')}
        </div>
      </div>

      {saveError && <div style={{ marginTop: 10, fontSize: 12, color: 'var(--fail)' }}>{saveError}</div>}

      {scan.status === 'paused' &&
        (Number.isInteger(data.surface.scopePolicy?.max_total_requests) ||
          Number.isInteger(data.surface.scopePolicy?.max_duration_seconds)) && (
          <div style={{ marginTop: 12, padding: '10px 11px', border: '1px solid var(--border)', borderRadius: 8 }}>
            <div className="mono" style={{ fontSize: 10, color: 'var(--text-3)', textTransform: 'uppercase' }}>
              Extend paused scan budget
            </div>
            <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'end', gap: 9, marginTop: 8 }}>
              {Number.isInteger(data.surface.scopePolicy?.max_total_requests) && (
                <label style={{ display: 'grid', gap: 4, fontSize: 10.5, color: 'var(--text-3)' }}>
                  Total request ceiling
                  <input
                    type="number"
                    min={data.surface.scopePolicy.max_total_requests + 1}
                    max={10000000}
                    value={budgetDraft.requests}
                    onChange={(event) => setBudgetDraft((prev) => ({ ...prev, requests: event.target.value }))}
                    disabled={savingBudget}
                    style={{ width: 150 }}
                  />
                </label>
              )}
              {Number.isInteger(data.surface.scopePolicy?.max_duration_seconds) && (
                <label style={{ display: 'grid', gap: 4, fontSize: 10.5, color: 'var(--text-3)' }}>
                  Total duration ceiling (minutes)
                  <input
                    type="number"
                    min={Math.ceil(data.surface.scopePolicy.max_duration_seconds / 60) + 1}
                    max={43200}
                    value={budgetDraft.minutes}
                    onChange={(event) => setBudgetDraft((prev) => ({ ...prev, minutes: event.target.value }))}
                    disabled={savingBudget}
                    style={{ width: 150 }}
                  />
                </label>
              )}
              <Button style={{ height: 31 }} disabled={savingBudget} onClick={saveBudgetExtension}>
                {savingBudget ? 'Saving…' : 'Save extension'}
              </Button>
            </div>
            {budgetError && <div style={{ marginTop: 7, fontSize: 11, color: 'var(--fail)' }}>{budgetError}</div>}
            <div style={{ marginTop: 7, fontSize: 10.5, color: 'var(--text-3)' }}>
              This raises only the configured ceiling. Scope stays frozen; use Resume after saving to continue from the
              checkpoint.
            </div>
          </div>
        )}

      {targets.length > 0 && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 6, marginTop: 12 }}>
          {targets.map((target) => (
            <div
              key={target.id}
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: 10,
                padding: '6px 9px',
                borderRadius: 8,
                border: '1px solid var(--border)',
                background: 'var(--surface-2)',
              }}
            >
              <div style={{ minWidth: 0 }}>
                <span className="mono" style={{ fontSize: 12, overflowWrap: 'anywhere' }}>
                  {target.value}
                </span>
                <span className="mono" style={{ fontSize: 10.5, color: 'var(--text-3)', marginLeft: 8 }}>
                  {target.source}
                </span>
              </div>
              {editable ? (
                <select
                  value={target.state === 'candidate' ? 'blocked' : target.state}
                  disabled={savingHost === target.value}
                  onChange={(e) => updateHostState(target.value, e.target.value)}
                  aria-label={`Scope state for ${target.value}`}
                  style={{
                    height: 26,
                    borderRadius: 6,
                    border: '1px solid var(--border)',
                    background: 'var(--surface)',
                    color: 'var(--text)',
                    fontSize: 11.5,
                  }}
                >
                  <option value="attackable">Attackable</option>
                  <option value="visit_only">Allow visit</option>
                  <option value="blocked">Blocked</option>
                </select>
              ) : (
                <span className="mono" style={{ fontSize: 10.5, color: 'var(--text-3)' }}>
                  {SCOPE_STATE_LABELS[target.state] || target.state}
                </span>
              )}
            </div>
          ))}
        </div>
      )}

      <div style={{ marginTop: 14 }}>
        <div style={{ display: 'flex', alignItems: 'baseline', justifyContent: 'space-between', gap: 10 }}>
          <div
            className="mono"
            style={{ fontSize: 10, letterSpacing: '0.05em', color: 'var(--text-3)', textTransform: 'uppercase' }}
          >
            Auth profiles
          </div>
          {editableAuth && !editingAuth && (
            <Button variant="subtle" style={{ height: 26 }} onClick={startAuthEdit}>
              {(surface.authProfiles || []).length ? 'Edit profiles' : 'Add profiles'}
            </Button>
          )}
        </div>

        {editingAuth ? (
          <div style={{ marginTop: 8 }}>
            <AuthProfilesEditor profiles={authDraft} onChange={setAuthDraft} disabled={savingAuth} compact />
            {authError && <div style={{ marginTop: 8, fontSize: 12, color: 'var(--fail)' }}>{authError}</div>}
            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8, marginTop: 9 }}>
              <Button
                variant="ghost"
                style={{ height: 30 }}
                disabled={savingAuth}
                onClick={() => setEditingAuth(false)}
              >
                Cancel
              </Button>
              <Button style={{ height: 30 }} disabled={savingAuth || !authDraftValid} onClick={saveAuthProfiles}>
                {savingAuth ? 'Saving…' : 'Save profiles'}
              </Button>
            </div>
          </div>
        ) : (surface.authProfiles || []).length > 0 ? (
          <>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 4, marginTop: 6 }}>
              {(surface.authProfiles || []).map((profile) => (
                <div
                  key={profile.id}
                  className="mono"
                  style={{ display: 'flex', alignItems: 'baseline', gap: 10, fontSize: 11.5, flexWrap: 'wrap' }}
                >
                  <span style={{ fontWeight: 600 }}>{profile.label}</span>
                  <span style={{ color: 'var(--text-3)' }}>
                    {profile.kind}
                    {profile.role ? ` · ${profile.role}` : ''}
                  </span>
                  <span style={{ color: 'var(--text-3)' }}>{profile.secretRef}</span>
                  <span
                    style={{
                      color:
                        profile.status === 'ready'
                          ? 'var(--run)'
                          : profile.status === 'invalid'
                            ? 'var(--fail)'
                            : 'var(--pend)',
                    }}
                  >
                    {profile.status || 'missing'}
                  </span>
                  {profile.lastError && (
                    <span style={{ color: 'var(--fail)', fontSize: 10.5 }}>{profile.lastError}</span>
                  )}
                </div>
              ))}
            </div>
            {(surface.authProfiles || []).some((profile) => profile.status !== 'ready') && (
              <div style={{ fontSize: 11, color: 'var(--text-3)', marginTop: 5 }}>
                A ready profile means its credential file can be loaded; a browser login must also be confirmed before
                that identity is used. If login discovery or authentication fails, identity-scoped actions remain
                blocked while the lead agent continues unauthenticated work. Saving updated profiles on a partial result
                resumes the scan.
              </div>
            )}
          </>
        ) : (
          <div style={{ fontSize: 11.5, color: 'var(--text-3)', marginTop: 6 }}>
            No auth profiles. The scan tests unauthenticated surfaces only.
          </div>
        )}
      </div>

      {endpoints.length > 0 && (
        <div style={{ marginTop: 14, overflowX: 'auto' }}>
          <table className="mono" style={{ width: '100%', borderCollapse: 'collapse', fontSize: 11.5 }}>
            <thead>
              <tr style={{ color: 'var(--text-3)', textAlign: 'left' }}>
                <th style={{ padding: '3px 6px' }}>method</th>
                <th style={{ padding: '3px 6px' }}>HTTP</th>
                <th style={{ padding: '3px 6px' }}>url</th>
                <th style={{ padding: '3px 6px' }}>source</th>
                <th style={{ padding: '3px 6px' }}>params</th>
              </tr>
            </thead>
            <tbody>
              {endpoints.map((endpoint) => (
                <tr key={endpoint.id} style={{ borderTop: '1px solid var(--border)' }}>
                  <td style={{ padding: '4px 6px', color: 'var(--accent)' }}>{endpoint.method}</td>
                  <td style={{ padding: '4px 6px', color: 'var(--text-3)' }}>{endpoint.responseStatus ?? '—'}</td>
                  <td style={{ padding: '4px 6px', overflowWrap: 'anywhere' }}>{endpoint.url}</td>
                  <td
                    title={(endpoint.observations || [])
                      .map((observation) => `${observation.source} · ${observation.observed_at || 'time unknown'}`)
                      .join('\n')}
                    style={{ padding: '4px 6px', color: 'var(--text-3)' }}
                  >
                    {endpoint.source || 'recon'}
                  </td>
                  <td style={{ padding: '4px 6px', color: 'var(--text-3)' }}>
                    {(endpoint.params || []).filter((name) => !(endpoint.bodyParams || []).includes(name)).join(', ') ||
                      '—'}
                    {(endpoint.bodyParams || []).length > 0 && (
                      <div style={{ marginTop: 3 }}>body: {endpoint.bodyParams.join(', ')}</div>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <InvestigationGraphPanel graph={investigationGraph} />

      {(taskList.length > 0 || tasks.campaign) && (
        <div style={{ marginTop: 14 }}>
          <div
            className="mono"
            style={{ fontSize: 10, letterSpacing: '0.05em', color: 'var(--text-3)', textTransform: 'uppercase' }}
          >
            Campaign
          </div>
          {tasks.campaign && (
            <div style={{ fontSize: 11.5, color: 'var(--text-3)', marginTop: 4 }}>
              {tasks.campaign.phase} · {tasks.campaign.state}
              {tasks.campaign.stopReason
                ? ` · ${tasks.campaign.state === 'paused' ? 'paused' : 'stopped'}: ${tasks.campaign.stopReason}`
                : ''}
            </div>
          )}
          <div style={{ display: 'flex', flexDirection: 'column', gap: 4, marginTop: 8 }}>
            {taskList.map((task) => (
              <div
                key={task.id}
                style={{ border: '1px solid var(--border)', borderRadius: 6, padding: '7px 9px', fontSize: 11.5 }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', gap: 10 }}>
                  <span className="mono" style={{ minWidth: 0, overflowWrap: 'anywhere' }}>
                    {task.vulnClass} · {task.role || 'Unauthenticated'} · {task.input?.method || 'GET'}{' '}
                    {task.input?.url || `endpoint ${task.endpointId || '—'}`}
                  </span>
                  <span
                    style={{
                      color:
                        task.state === 'failed'
                          ? 'var(--fail)'
                          : task.state === 'blocked_by_policy'
                            ? 'var(--pend)'
                            : 'var(--text-3)',
                      flex: 'none',
                    }}
                  >
                    {campaignTaskStateLabel(
                      task.state,
                      task.vulnClass,
                      task.representativeState,
                      task.vulnerabilityId,
                      task.diagnostic?.code,
                      task.findingValidations
                    )}
                  </span>
                </div>
                <div style={{ color: 'var(--text-3)', marginTop: 4, overflowWrap: 'anywhere' }}>
                  {task.routeCount > 1 ? `${task.routeCount} routes in one model task · ` : ''}
                  {task.input?.discoverySources?.length
                    ? `discovered via ${task.input.discoverySources.join(', ')} · `
                    : ''}
                  {task.input?.params?.length ? `params: ${task.input.params.join(', ')} · ` : ''}
                  {task.attempts || 0} attempts
                  {task.execution?.durationMs || task.diagnostic?.durationMs
                    ? ` · ${Math.round((task.execution?.durationMs || task.diagnostic?.durationMs) / 1000)}s`
                    : ''}
                  {task.summary ? ` · ${task.summary}` : ''}
                  {task.rejectedFindingCandidates
                    ? ` · ${task.rejectedFindingCandidates} finding candidate(s) rejected by scope or replay checks`
                    : ''}
                </div>
                {(task.candidateDiagnostics || []).length > 0 && (
                  <details style={{ marginTop: 5, color: 'var(--text-3)' }}>
                    <summary style={{ cursor: 'pointer' }}>
                      Candidate audit · {task.candidateDiagnostics.length} retained · replay evidence is not implied
                    </summary>
                    {task.candidateArtifact && (
                      <div className="mono" style={{ marginTop: 5, overflowWrap: 'anywhere' }}>
                        Evidence #{task.candidateArtifact.id || 'not indexed'} · {task.candidateArtifact.relativePath}
                        {task.candidateArtifact.sha256 ? ` · SHA-256 ${task.candidateArtifact.sha256}` : ''}
                      </div>
                    )}
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 7, marginTop: 6 }}>
                      {task.candidateDiagnostics.map((candidate, index) => (
                        <div
                          key={`${task.id}-candidate-${candidate.candidateIndex ?? index}`}
                          style={{ borderLeft: '2px solid var(--border)', paddingLeft: 7, overflowWrap: 'anywhere' }}
                        >
                          <div className="mono">
                            Candidate {candidate.candidateIndex ?? index + 1} · {candidate.stage}: {candidate.reason}
                          </div>
                          {candidate.candidate?.title && <div>{candidate.candidate.title}</div>}
                          {candidate.candidate?.url && (
                            <div className="mono">
                              {candidate.candidate.method || 'GET'} {candidate.candidate.url}
                            </div>
                          )}
                          {candidate.candidate?.description && <div>{candidate.candidate.description}</div>}
                          {candidate.candidate?.evidence && (
                            <div style={{ whiteSpace: 'pre-wrap' }}>Evidence: {candidate.candidate.evidence}</div>
                          )}
                          {candidate.evidenceId && <div className="mono">Replay artifact: {candidate.evidenceId}</div>}
                        </div>
                      ))}
                    </div>
                  </details>
                )}
                {(task.execution || (task.diagnostic?.fallbackAttempts || []).length > 0) && (
                  <div style={{ color: 'var(--text-3)', marginTop: 4, overflowWrap: 'anywhere' }}>
                    Model attempts:{' '}
                    {(task.execution?.fallbackAttempts || task.diagnostic?.fallbackAttempts || []).length
                      ? (task.execution?.fallbackAttempts || task.diagnostic?.fallbackAttempts || [])
                          .map(
                            (attempt) =>
                              `${attempt.provider || 'provider'}/${attempt.model || 'model'} ${attempt.state || 'unknown'}` +
                              (attempt.code ? ` (${attempt.code})` : '') +
                              (attempt.diagnostic?.stage ? ` · ${attempt.diagnostic.stage}` : '') +
                              (attempt.diagnostic?.dockerMessage
                                ? ` · ${attempt.diagnostic.dockerMessage}`
                                : attempt.diagnostic?.stderrExcerpt
                                  ? ` · ${attempt.diagnostic.stderrExcerpt}`
                                  : '')
                          )
                          .join(' → ')
                      : `${task.execution?.provider || 'provider'}/${task.execution?.model || 'model'}`}
                  </div>
                )}
                {task.execution && (
                  <details style={{ marginTop: 5, color: 'var(--text-3)' }}>
                    <summary style={{ cursor: 'pointer' }}>
                      HTTP activity · {task.execution.brokerRequestCount || 0} brokered request(s) ·{' '}
                      {task.execution.parameterValueCount || 0} parameter value(s) ·{' '}
                      {task.execution.blockedDirectRequestCount || 0} blocked direct request(s)
                    </summary>
                    {task.execution.traceArtifact && (
                      <div className="mono" style={{ marginTop: 5, overflowWrap: 'anywhere' }}>
                        Durable trace #{task.execution.traceArtifact.id || 'not indexed'} ·{' '}
                        {task.execution.traceArtifact.relativePath}
                        {task.execution.traceArtifact.sha256 ? ` · SHA-256 ${task.execution.traceArtifact.sha256}` : ''}
                      </div>
                    )}
                    {!task.execution.requestAuditEnforced && (
                      <div style={{ marginTop: 5 }}>
                        Request broker enforcement was unavailable for this runtime; direct proxy requests may not be
                        attributable to this task.
                      </div>
                    )}
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 4, marginTop: 6 }}>
                      {(task.execution.requestEvents || []).map((event, index) => (
                        <div
                          key={`${task.id}-request-${event.requestId || index}`}
                          className="mono"
                          style={{ borderLeft: '2px solid var(--border)', paddingLeft: 7, overflowWrap: 'anywhere' }}
                        >
                          {event.channel} · {event.allowed ? 'allowed' : 'blocked'} · {event.method} {event.target}
                          {event.status != null ? ` · HTTP ${event.status}` : ''}
                          {event.authProfile ? ` · ${event.authProfile}` : ''}
                          {event.queryParameterNames?.length || event.bodyParameterNames?.length
                            ? ` · fields: ${[...(event.queryParameterNames || []), ...(event.bodyParameterNames || [])].join(', ')}`
                            : ''}
                          {event.parameterValueCount ? ` · ${event.parameterValueCount} input value(s)` : ''}
                          {event.responseTruncated ? ' · response summary truncated' : ''}
                          {event.reason ? ` · ${event.reason}` : ''}
                        </div>
                      ))}
                      {!task.execution.requestEvents?.length && (
                        <div>No target HTTP requests were recorded through this task’s request broker.</div>
                      )}
                    </div>
                    {task.execution.followUp && (
                      <div style={{ marginTop: 8, borderTop: '1px solid var(--border)', paddingTop: 6 }}>
                        <strong>
                          {task.execution.followUp.continueReview ? 'Next autonomous branch' : 'Follow-up decision'}
                        </strong>
                        {task.execution.followUp.nextFocus && <div>{task.execution.followUp.nextFocus}</div>}
                        {task.execution.followUp.evidenceBasis && (
                          <div>Evidence basis: {task.execution.followUp.evidenceBasis}</div>
                        )}
                        {task.execution.followUp.stopCondition && (
                          <div>Stop condition: {task.execution.followUp.stopCondition}</div>
                        )}
                        {task.execution.followUp.queueReason && <div>{task.execution.followUp.queueReason}</div>}
                      </div>
                    )}
                  </details>
                )}
                {task.diagnostic && (
                  <div style={{ color: 'var(--fail)', marginTop: 4, overflowWrap: 'anywhere' }}>
                    {task.diagnostic.code}: {task.diagnostic.message}
                    {task.diagnostic.provider
                      ? ` · ${task.diagnostic.provider}/${task.diagnostic.model || 'model'}`
                      : ''}
                    {task.diagnostic.fallbackAttempts?.length
                      ? ` · ${task.diagnostic.fallbackAttempts.length} provider attempts`
                      : ''}
                    {task.diagnostic.retryable ? ' · retryable' : ''}
                  </div>
                )}
                {(task.routeOutcomes || []).length > 0 && (
                  <details style={{ marginTop: 5, color: 'var(--text-3)' }}>
                    <summary style={{ cursor: 'pointer' }}>
                      Per-route outcomes · agent-reported, not network-verified
                    </summary>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 4, marginTop: 5 }}>
                      {task.routeOutcomes.map((outcome, index) => (
                        <div key={`${task.id}-outcome-${index}`} className="mono" style={{ overflowWrap: 'anywhere' }}>
                          {outcome.method} {outcome.url} · {outcome.status.replaceAll('_', ' ')}
                          {outcome.params?.length ? ` · params: ${outcome.params.join(', ')}` : ''}
                          {outcome.summary ? ` · ${outcome.summary}` : ''}
                        </div>
                      ))}
                    </div>
                  </details>
                )}
                {(task.input?.candidateRoutes || []).length > 1 && (
                  <details style={{ marginTop: 5, color: 'var(--text-3)' }}>
                    <summary style={{ cursor: 'pointer' }}>Grouped route candidates</summary>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 3, marginTop: 5 }}>
                      {task.input.candidateRoutes.map((route, index) => (
                        <div key={`${task.id}-route-${index}`} className="mono" style={{ overflowWrap: 'anywhere' }}>
                          {route.method} {route.url}
                          {route.params?.length ? ` · params: ${route.params.join(', ')}` : ''}
                        </div>
                      ))}
                    </div>
                  </details>
                )}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

function ScanEvidencePanel({ scan }) {
  const { data, loading, error } = useFetch(() => api.scanEvidence(scan.id), [scan.id], { pollMs: 15000 });

  if (loading && !data) {
    return (
      <div style={{ marginBottom: 24 }}>
        <Spinner />
      </div>
    );
  }
  if (error) {
    return (
      <div style={{ marginBottom: 24 }}>
        <ErrorState error={error} />
      </div>
    );
  }
  if (!data) return null;

  const artifacts = data.artifacts || [];

  return (
    <div
      style={{
        border: '1px solid var(--border)',
        borderRadius: 10,
        padding: '15px 17px',
        background: 'var(--surface)',
        marginBottom: 24,
      }}
    >
      <div style={{ display: 'flex', alignItems: 'baseline', justifyContent: 'space-between', gap: 12 }}>
        <div>
          <div
            className="mono"
            style={{ fontSize: 10, letterSpacing: '0.05em', color: 'var(--text-3)', textTransform: 'uppercase' }}
          >
            Validation evidence
          </div>
          <div style={{ fontSize: 11.5, color: 'var(--text-3)', marginTop: 4 }}>
            {artifacts.length
              ? `${artifacts.length} deterministic artifact${artifacts.length === 1 ? '' : 's'} backing promoted findings. Response previews are truncated snapshots.`
              : 'No deterministic proof yet. Findings stay candidates until a validator confirms one.'}
          </div>
        </div>
      </div>

      {artifacts.length > 0 && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 10, marginTop: 12 }}>
          {artifacts.map((artifact) => (
            <div
              key={artifact.id}
              style={{
                border: '1px solid var(--border)',
                borderRadius: 9,
                padding: '11px 12px',
                background: 'var(--surface-2)',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'baseline', justifyContent: 'space-between', gap: 10 }}>
                <div style={{ minWidth: 0 }}>
                  <div style={{ fontSize: 12.5, fontWeight: 600, overflowWrap: 'anywhere' }}>
                    {artifact.title || artifact.vulnClass || 'Validated finding'}
                  </div>
                  <div
                    className="mono"
                    style={{ fontSize: 11, color: 'var(--text-2)', marginTop: 3, overflowWrap: 'anywhere' }}
                  >
                    {artifact.url || artifact.vulnerability?.location || '—'}
                    {artifact.parameter ? ` · ${artifact.parameter}` : ''}
                  </div>
                </div>
                <div className="mono" style={{ display: 'flex', gap: 6, flex: 'none', fontSize: 10.5 }}>
                  {artifact.vulnClass && <span style={{ color: 'var(--accent)' }}>{artifact.vulnClass}</span>}
                  {artifact.confidence && <span style={{ color: 'var(--text-3)' }}>{artifact.confidence}</span>}
                  <span style={{ color: artifact.decisive ? 'var(--run)' : 'var(--pend)' }}>
                    {artifact.decisive ? 'decisive' : artifact.status}
                  </span>
                </div>
              </div>

              {artifact.detail && (
                <div style={{ fontSize: 11.5, color: 'var(--text-2)', marginTop: 6, lineHeight: 1.5 }}>
                  {artifact.detail}
                </div>
              )}

              {artifact.requests.length > 0 && (
                <div style={{ marginTop: 7 }}>
                  <div className="mono" style={{ fontSize: 10, color: 'var(--text-3)', marginBottom: 3 }}>
                    replay requests
                  </div>
                  {artifact.requests.map((request, index) => (
                    <details key={index} style={{ borderTop: '1px solid var(--border)', padding: '3px 0' }}>
                      <summary
                        className="mono"
                        style={{ fontSize: 10.5, color: 'var(--text-2)', cursor: 'pointer', overflowWrap: 'anywhere' }}
                      >
                        {request.status ?? '—'} · {request.length ?? 0}B · {request.url}
                      </summary>
                      {request.bodyPreview ? (
                        <pre
                          className="mono"
                          style={{
                            margin: '5px 0 0',
                            padding: '6px 8px',
                            borderRadius: 6,
                            background: 'var(--surface)',
                            border: '1px solid var(--border)',
                            fontSize: 10.5,
                            maxHeight: 220,
                            overflow: 'auto',
                            whiteSpace: 'pre-wrap',
                            overflowWrap: 'anywhere',
                          }}
                        >
                          {request.bodyPreview}
                        </pre>
                      ) : (
                        <div style={{ fontSize: 10.5, color: 'var(--text-3)', marginTop: 4 }}>
                          No response body captured for this request.
                        </div>
                      )}
                    </details>
                  ))}
                </div>
              )}

              {artifact.replayCommand && (
                <div style={{ marginTop: 8 }}>
                  <div className="mono" style={{ fontSize: 10, color: 'var(--text-3)', marginBottom: 3 }}>
                    {artifact.replayCommandKind === 'suggested' ? 'suggested request command' : 'recorded command'}
                  </div>
                  <pre
                    className="mono"
                    style={{
                      margin: 0,
                      padding: '6px 8px',
                      borderRadius: 6,
                      background: 'var(--surface)',
                      border: '1px solid var(--border)',
                      fontSize: 11,
                      whiteSpace: 'pre-wrap',
                      overflowWrap: 'anywhere',
                    }}
                  >
                    {artifact.replayCommand}
                  </pre>
                </div>
              )}

              <div
                className="mono"
                style={{
                  display: 'flex',
                  flexWrap: 'wrap',
                  gap: '2px 12px',
                  marginTop: 7,
                  fontSize: 10,
                  color: 'var(--text-3)',
                }}
              >
                <span>artifact {artifact.id}</span>
                {artifact.exitCode != null && <span>exit {artifact.exitCode}</span>}
                {artifact.sha256?.stdout && <span>sha256 {artifact.sha256.stdout.slice(0, 16)}…</span>}
                {artifact.vulnerability?.id && (
                  <Link
                    to={`/scans/${scan.id}/vulnerabilities/${artifact.vulnerability.id}`}
                    style={{ color: 'var(--accent)' }}
                  >
                    open finding
                  </Link>
                )}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

function formatExtraValue(value) {
  if (typeof value === 'string') return value;
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return String(value);
  }
}
