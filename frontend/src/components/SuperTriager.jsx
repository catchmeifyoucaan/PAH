import { useCallback, useEffect, useMemo, useState } from 'react';
import { api } from '../api/client.js';

const LIVE_TARGETS = new Set(['web_app', 'domain', 'domain_list']);

function errorText(error) {
  return error?.message || 'The request failed. Check the scan and try again.';
}

function ActionButton({ children, onClick, disabled, tone = 'default' }) {
  const colors =
    tone === 'danger'
      ? { color: 'var(--red, #e35d6a)', borderColor: 'var(--red, #e35d6a)' }
      : tone === 'primary'
        ? { color: 'var(--accent, #7c8cff)', borderColor: 'var(--accent, #7c8cff)' }
        : { color: 'var(--text-1)', borderColor: 'var(--border)' };
  return (
    <button
      type="button"
      onClick={onClick}
      disabled={disabled}
      style={{
        ...colors,
        border: `1px solid ${colors.borderColor}`,
        borderRadius: 7,
        background: 'var(--surface)',
        padding: '7px 11px',
        fontSize: 12,
        fontWeight: 600,
        cursor: disabled ? 'not-allowed' : 'pointer',
        opacity: disabled ? 0.55 : 1,
      }}
    >
      {children}
    </button>
  );
}

function Status({ value }) {
  const label = String(value || 'unknown').replaceAll('_', ' ');
  return (
    <span
      style={{
        display: 'inline-block',
        border: '1px solid var(--border)',
        borderRadius: 99,
        padding: '3px 8px',
        fontSize: 10,
        textTransform: 'uppercase',
        letterSpacing: '.04em',
        color: value === 'confirmed' || value === 'completed' ? 'var(--green, #4fb477)' : 'var(--text-2)',
      }}
    >
      {label}
    </span>
  );
}

export default function SuperTriager({ vulnerability, targetKind }) {
  const findingId = vulnerability?.id;
  const findingData =
    vulnerability?.jsonAnswer && typeof vulnerability.jsonAnswer === 'object' ? vulnerability.jsonAnswer : {};
  const findingClass = String(
    findingData.vuln_class || vulnerability?.vuln_class || vulnerability?.vulnerability_type || ''
  ).toLowerCase();
  const needsObjectControl = [
    'idor',
    'access_control',
    'broken_function_authorization',
    'broken_object_property_authorization',
  ].includes(findingClass);
  const needsPropertyControl = findingClass === 'broken_object_property_authorization';
  const findingUrl = String(findingData.url || findingData.location || '');
  let validFindingUrl = false;
  try {
    const parsed = new URL(findingUrl);
    validFindingUrl = ['http:', 'https:'].includes(parsed.protocol) && !parsed.username && !parsed.password;
  } catch {
    validFindingUrl = false;
  }
  const findingHasProvenance =
    findingData.source !== 'web_campaign' ||
    Boolean(findingData.source_task?.id && findingData.source_task?.vulnerability_class);
  const findingReady = Boolean(
    String(findingData.title || findingData.summary || '').trim() &&
    String(findingData.description || findingData.explanation || findingData.evidence || '').trim() &&
    validFindingUrl &&
    findingHasProvenance
  );
  const [cases, setCases] = useState([]);
  const [identities, setIdentities] = useState([]);
  const [ownerLabel, setOwnerLabel] = useState('');
  const [attackerLabel, setAttackerLabel] = useState('');
  const [responseMarker, setResponseMarker] = useState('');
  const [propertyName, setPropertyName] = useState('');
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const isLiveTarget = LIVE_TARGETS.has(targetKind);

  const refresh = useCallback(async () => {
    if (!findingId) return;
    try {
      const [caseRows, identityData] = await Promise.all([
        api.get(`/pah/escalations/by-finding/${findingId}`),
        api.get(`/pah/escalations/identities/${findingId}`),
      ]);
      setCases(Array.isArray(caseRows) ? caseRows : []);
      const available = Array.isArray(identityData?.identities) ? identityData.identities : [];
      setIdentities(available);
      setOwnerLabel((current) => current || available[0]?.label || '');
      setAttackerLabel((current) => current || available[1]?.label || '');
      setError('');
    } catch (fetchError) {
      setError(errorText(fetchError));
    } finally {
      setLoading(false);
    }
  }, [findingId]);

  useEffect(() => {
    setLoading(true);
    refresh();
    const timer = window.setInterval(refresh, 4_000);
    return () => window.clearInterval(timer);
  }, [refresh]);

  const latest = cases[0] || null;
  const active = cases.some((item) => ['pending', 'running', 'paused'].includes(item.status));
  const canAttachControlledObject =
    needsObjectControl &&
    ['pending', 'paused'].includes(latest?.status) &&
    !(latest.steps || []).some((step) => step.attemptCount > 0 || ['attempted', 'confirmed'].includes(step.status));
  const resumable =
    latest &&
    ['paused', 'blocked'].includes(latest.status) &&
    [
      'operator_paused',
      'request_budget',
      'wall_clock_budget',
      'worker_interrupted',
      'reviewer_unavailable',
      'agent_followup_budget',
      'branch_budget',
      'main_agent_retryable_error',
    ].includes(latest.stopReason);
  const start = async () => {
    setBusy(true);
    setError('');
    try {
      const body = { vulnerabilityId: findingId };
      if (needsObjectControl) {
        body.controlledObject = {
          ownerLabel,
          attackerLabel,
          responseMarker,
          ...(needsPropertyControl ? { propertyName } : {}),
        };
      }
      await api.post('/pah/escalations', body);
      await refresh();
    } catch (requestError) {
      setError(errorText(requestError));
    } finally {
      setBusy(false);
    }
  };

  const control = async (caseId, action, extra = {}) => {
    setBusy(true);
    setError('');
    try {
      await api.post(`/pah/escalations/${caseId}/${action}`, extra);
      await refresh();
    } catch (requestError) {
      setError(errorText(requestError));
    } finally {
      setBusy(false);
    }
  };

  const knownLabels = useMemo(() => new Set(identities.map((identity) => identity.label)), [identities]);

  if (!isLiveTarget) {
    return (
      <div style={{ color: 'var(--text-2)', fontSize: 13 }}>
        Super Triager escalation is available for live Web2 and domain scans.
      </div>
    );
  }

  return (
    <section style={{ border: '1px solid var(--border)', borderRadius: 12, background: 'var(--surface)', padding: 18 }}>
      <div
        style={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'flex-start',
          gap: 14,
          flexWrap: 'wrap',
        }}
      >
        <div>
          <h2 style={{ fontSize: 17, margin: 0 }}>Super Triager</h2>
          <p style={{ color: 'var(--text-2)', fontSize: 12, margin: '7px 0 0', maxWidth: 760 }}>
            Replays this finding against the scan’s pinned target and scope. Only the engine’s scope proxy can send
            requests; no model claim can mark proof as confirmed.
          </p>
        </div>
        {(!active || canAttachControlledObject) && (
          <ActionButton
            tone="primary"
            disabled={
              busy ||
              loading ||
              !findingReady ||
              (needsObjectControl &&
                (!ownerLabel ||
                  !attackerLabel ||
                  ownerLabel === attackerLabel ||
                  responseMarker.trim().length < 8 ||
                  (needsPropertyControl && !/^[A-Za-z0-9_$.-]{1,100}$/.test(propertyName.trim()))))
            }
            onClick={start}
          >
            {busy ? 'Starting…' : canAttachControlledObject ? 'Attach test object & resume' : 'Start escalation'}
          </ActionButton>
        )}
      </div>

      {needsObjectControl && (
        <div
          style={{
            marginTop: 16,
            padding: 13,
            border: '1px solid var(--border)',
            borderRadius: 9,
            background: 'var(--surface-2)',
          }}
        >
          <div style={{ fontSize: 12, fontWeight: 700, marginBottom: 5 }}>Controlled test object</div>
          <p style={{ fontSize: 11, color: 'var(--text-2)', margin: '0 0 12px' }}>
            For access-control findings, use only an object owned by one of these configured test identities and a
            synthetic marker visible in that object. The same marker must not be real user data. After the selected
            comparison, Open·kritt checks the same marker against the remaining ready test identities; it never expands
            to unrelated objects or accounts.
          </p>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: 10 }}>
            <label style={{ display: 'grid', gap: 5, fontSize: 11, color: 'var(--text-2)' }}>
              Owner identity
              <select value={ownerLabel} onChange={(event) => setOwnerLabel(event.target.value)} style={fieldStyle}>
                <option value="">Choose identity</option>
                {identities.map((identity) => (
                  <option key={identity.label} value={identity.label}>
                    {identity.label}
                    {identity.role ? ` · ${identity.role}` : ''}
                  </option>
                ))}
              </select>
            </label>
            <label style={{ display: 'grid', gap: 5, fontSize: 11, color: 'var(--text-2)' }}>
              Second identity
              <select
                value={attackerLabel}
                onChange={(event) => setAttackerLabel(event.target.value)}
                style={fieldStyle}
              >
                <option value="">Choose identity</option>
                {identities
                  .filter((identity) => identity.label !== ownerLabel)
                  .map((identity) => (
                    <option key={identity.label} value={identity.label}>
                      {identity.label}
                      {identity.role ? ` · ${identity.role}` : ''}
                    </option>
                  ))}
              </select>
            </label>
            <label style={{ display: 'grid', gap: 5, fontSize: 11, color: 'var(--text-2)' }}>
              Synthetic response marker
              <input
                value={responseMarker}
                onChange={(event) => setResponseMarker(event.target.value)}
                placeholder="e.g. pah-test-canary-7f3a2"
                style={fieldStyle}
              />
            </label>
            {needsPropertyControl && (
              <label style={{ display: 'grid', gap: 5, fontSize: 11, color: 'var(--text-2)' }}>
                JSON property path containing the marker
                <input
                  value={propertyName}
                  onChange={(event) => setPropertyName(event.target.value)}
                  placeholder="e.g. profile.displayName"
                  style={fieldStyle}
                />
              </label>
            )}
          </div>
          {identities.length < 2 && (
            <div style={{ color: 'var(--orange, #d89b42)', fontSize: 11, marginTop: 9 }}>
              Two ready test identities are required for an access-control replay.
            </div>
          )}
          {!knownLabels.has(ownerLabel) && ownerLabel && (
            <div style={{ color: 'var(--orange, #d89b42)', fontSize: 11, marginTop: 8 }}>
              The selected owner identity is no longer ready.
            </div>
          )}
        </div>
      )}

      {error && (
        <div role="alert" style={{ color: 'var(--red, #e35d6a)', fontSize: 12, marginTop: 12 }}>
          {error}
        </div>
      )}
      {loading ? (
        <div style={{ color: 'var(--text-3)', fontSize: 12, marginTop: 14 }}>Loading case history…</div>
      ) : null}
      {!loading && !latest && (
        <div style={{ color: 'var(--text-3)', fontSize: 12, marginTop: 14 }}>
          {findingReady
            ? 'No escalation case yet. Starting one pins the current finding, scan scope, and available test identities.'
            : 'This legacy candidate is incomplete. Super Triager needs a title, explanation or evidence, a valid HTTP(S) URL, and web campaign task provenance before replay.'}
        </div>
      )}

      {latest && (
        <div style={{ marginTop: 16 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            <Status value={latest.status} />
            <span style={{ color: 'var(--text-3)', fontSize: 11 }}>
              Case {latest.id} · phase {latest.phase} · {latest.counters?.requests || 0} HTTP requests ·{' '}
              {Math.floor(latest.counters?.activeSeconds || 0)}s elapsed · {latest.steps?.length || 0} recorded branches
            </span>
            {latest.stopReason && (
              <span style={{ color: 'var(--text-2)', fontSize: 11 }}>
                Stopped: {latest.stopReason.replaceAll('_', ' ')}
              </span>
            )}
          </div>

          <div style={{ display: 'flex', gap: 8, marginTop: 10, flexWrap: 'wrap' }}>
            {['pending', 'running'].includes(latest.status) && (
              <ActionButton disabled={busy} onClick={() => control(latest.id, 'pause')}>
                Pause
              </ActionButton>
            )}
            {resumable && (
              <ActionButton
                tone="primary"
                disabled={busy}
                onClick={() => control(latest.id, 'resume')}
              >
                Resume
              </ActionButton>
            )}
            {!['completed', 'cancelled', 'failed'].includes(latest.status) && (
              <ActionButton tone="danger" disabled={busy} onClick={() => control(latest.id, 'cancel')}>
                Cancel
              </ActionButton>
            )}
          </div>

          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(160px, 1fr))',
              gap: 8,
              marginTop: 13,
            }}
          >
            <Summary label="Reported technical severity" value={latest.technicalSeverity || 'Unrated'} />
            <Summary label="Program eligibility" value={latest.programEligibility || 'unknown'} />
            <Summary label="Submission readiness" value={latest.submissionReadiness || 'not ready'} />
            <Summary
              label="Pinned scope"
              value={`${latest.targetSnapshot?.host || 'unknown'}${latest.targetSnapshot?.route || ''}`}
            />
            <Summary
              label="Pinned test identities and roles"
              value={
                latest.identitySnapshot
                  ?.map((profile) => `${profile.label}${profile.role ? ` · ${profile.role}` : ''}`)
                  .join(', ') ||
                latest.identityLabels?.join(', ') ||
                'Unauthenticated'
              }
            />
            <Summary
              label="Pinned reviewer model"
              value={
                [latest.modelSnapshot?.model, latest.modelSnapshot?.provider, latest.modelSnapshot?.harness]
                  .filter(Boolean)
                  .join(' · ') || 'Unavailable'
              }
            />
          </div>

          <div style={{ display: 'grid', gap: 10, marginTop: 14 }}>
            {(latest.steps || []).map((step) => (
              <StepCard key={step.id} step={step} />
            ))}
          </div>
          {latest.reviewerAssessment ? (
            <ReviewerAssessment assessment={latest.reviewerAssessment} steps={latest.steps || []} />
          ) : (
            <section
              role="status"
              style={{
                marginTop: 14,
                border: '1px solid var(--border)',
                borderRadius: 9,
                padding: 12,
                background: 'var(--surface-2)',
              }}
            >
              <strong style={{ fontSize: 12 }}>No automated assessment has been saved</strong>
              <p style={{ color: 'var(--text-2)', fontSize: 12, margin: '7px 0 0' }}>
                {latest.status === 'pending'
                  ? 'The escalation case is queued. Its branch history remains visible above.'
                  : latest.status === 'running'
                    ? 'The case is running. Its assessment will appear here when saved.'
                    : `The reviewer stopped before saving an assessment (${latest.stopReason || latest.status}). Resume the case to retry; this is not a finding verdict.`}
              </p>
            </section>
          )}
          <div style={{ color: 'var(--text-3)', fontSize: 10, marginTop: 11, overflowWrap: 'anywhere' }}>
            Scope SHA-256: {latest.scopeSha256} · Original evidence IDs:{' '}
            {latest.originalEvidenceIds?.join(', ') || `finding-record:${findingId} (inline data; no artifact indexed)`}
          </div>
          {cases.length > 1 && (
            <details style={{ marginTop: 15, borderTop: '1px solid var(--border)', paddingTop: 12 }}>
              <summary style={{ cursor: 'pointer', fontSize: 12, color: 'var(--text-2)' }}>
                Earlier escalation cases ({cases.length - 1})
              </summary>
              <div style={{ display: 'grid', gap: 12, marginTop: 12 }}>
                {cases.slice(1).map((item) => (
                  <article key={item.id} style={{ border: '1px solid var(--border)', borderRadius: 9, padding: 11 }}>
                    <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                      <Status value={item.status} />
                      <span style={{ color: 'var(--text-3)', fontSize: 10 }}>
                        Case {item.id} · {item.phase} · {item.counters?.requests || 0} requests
                      </span>
                      {item.stopReason && (
                        <span style={{ color: 'var(--text-2)', fontSize: 10 }}>
                          Stopped: {item.stopReason.replaceAll('_', ' ')}
                        </span>
                      )}
                    </div>
                    <div style={{ display: 'grid', gap: 8, marginTop: 10 }}>
                      {(item.steps || []).map((step) => (
                        <StepCard key={step.id} step={step} />
                      ))}
                    </div>
                  </article>
                ))}
              </div>
            </details>
          )}
        </div>
      )}
    </section>
  );
}

function ReviewerAssessment({ assessment, steps }) {
  const nextOperation = assessment.next_safe_probe?.safe_operation;
  const latestAgentStep = [...steps].reverse().find((step) => step.safeOperation?.type === 'main_agent_followup');
  const handoffState =
    nextOperation !== 'main_agent'
      ? 'Recommended next question · not executed'
      : latestAgentStep?.status === 'planned'
        ? 'Queued for the main scan agent'
        : latestAgentStep?.status === 'attempted' && latestAgentStep.finishedAt
          ? 'Main scan agent completed; results are being assessed'
          : latestAgentStep?.result?.agentState === 'retryable_failure'
            ? 'Main scan agent paused; resume to retry'
            : latestAgentStep?.status === 'blocked'
              ? 'Main scan agent stopped on a blocker'
              : 'Recommended for the main scan agent · not queued';
  return (
    <section
      style={{
        marginTop: 14,
        border: '1px solid var(--border)',
        borderRadius: 9,
        padding: 12,
        background: 'var(--surface-2)',
      }}
    >
      <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
        <strong style={{ fontSize: 12 }}>Skeptical reviewer</strong>
        <Status value={assessment.status} />
        <span style={{ color: 'var(--text-3)', fontSize: 10 }}>
          {assessment.model || 'selected scan model'} · {assessment.provider || 'provider unavailable'} · advisory only
        </span>
      </div>
      {!['available', 'fallback'].includes(assessment.status) ? (
        <p style={{ color: 'var(--text-2)', fontSize: 12, margin: '9px 0 0' }}>
          {assessment.reason ||
            `Reviewer unavailable (${assessment.error_code || 'unknown error'}). The branch audit above is preserved.`}
        </p>
      ) : (
        <>
          {assessment.status === 'fallback' && (
            <p style={{ color: 'var(--text-2)', fontSize: 11, margin: '9px 0 0' }}>
              The model reviewer returned invalid output. This summary was assembled from recorded branches and is not a
              model judgment. Error: {assessment.error_code || 'reviewer_error'}.
            </p>
          )}
          <p style={{ color: 'var(--text-2)', fontSize: 12, margin: '9px 0' }}>{assessment.evidence_summary}</p>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: 8 }}>
            <Summary label="Severity recommendation" value={assessment.technical_severity} />
            <Summary label="Program eligibility" value={assessment.program_eligibility} />
            <Summary label="Submission readiness recommendation" value={assessment.submission_readiness} />
          </div>
          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))',
              gap: 10,
              marginTop: 10,
            }}
          >
            <AssessmentList title="Attempted" items={assessment.attempted} />
            <AssessmentList title="Evidence that succeeded" items={assessment.successful} />
            <AssessmentList title="Failed or blocked" items={assessment.failed_or_blocked} />
            <AssessmentList title="Not tested" items={assessment.not_tested} />
            <AssessmentList title="Needs attention" items={assessment.needs_attention} />
          </div>
          <div
            style={{
              marginTop: 10,
              padding: 10,
              background: 'var(--surface)',
              border: '1px solid var(--border)',
              borderRadius: 7,
            }}
          >
            <div style={{ fontSize: 11, fontWeight: 700 }}>{handoffState}</div>
            <div style={{ color: 'var(--text-2)', fontSize: 11, marginTop: 5 }}>
              {assessment.next_safe_probe?.question || 'No additional probe recommended.'}
            </div>
            {assessment.next_safe_probe?.question && (
              <div style={{ color: 'var(--text-3)', fontSize: 10, marginTop: 5 }}>
                Evidence: {assessment.next_safe_probe.evidence_basis} · Expected impact:{' '}
                {assessment.next_safe_probe.expected_impact} · Identity: {assessment.next_safe_probe.required_identity}{' '}
                · Operation: {assessment.next_safe_probe.safe_operation} · Stop:{' '}
                {assessment.next_safe_probe.stop_condition}
              </div>
            )}
          </div>
        </>
      )}
    </section>
  );
}

function AssessmentList({ title, items }) {
  if (!Array.isArray(items) || items.length === 0) return null;
  return (
    <div style={{ border: '1px solid var(--border)', borderRadius: 7, padding: 9, background: 'var(--surface)' }}>
      <div style={{ fontSize: 10, color: 'var(--text-3)', textTransform: 'uppercase' }}>{title}</div>
      <ul style={{ color: 'var(--text-2)', fontSize: 11, paddingLeft: 17, margin: '6px 0 0' }}>
        {items.map((item, index) => (
          <li key={`${title}-${index}`}>{item}</li>
        ))}
      </ul>
    </div>
  );
}

function Summary({ label, value }) {
  return (
    <div style={{ background: 'var(--surface-2)', border: '1px solid var(--border)', borderRadius: 8, padding: 9 }}>
      <div style={{ color: 'var(--text-3)', fontSize: 10, textTransform: 'uppercase', letterSpacing: '.04em' }}>
        {label}
      </div>
      <div style={{ color: 'var(--text-1)', fontSize: 12, marginTop: 4, overflowWrap: 'anywhere' }}>
        {String(value)}
      </div>
    </div>
  );
}

function StepCard({ step }) {
  return (
    <article style={{ border: '1px solid var(--border)', borderRadius: 9, padding: 12 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8, alignItems: 'center' }}>
        <strong style={{ fontSize: 12 }}>
          {step.ordinal + 1}. {step.title}
        </strong>
        <Status value={step.status} />
      </div>
      <p style={{ color: 'var(--text-2)', fontSize: 12, margin: '8px 0' }}>{step.question}</p>
      <div style={{ fontSize: 11, color: 'var(--text-3)' }}>
        <div>
          <b>Evidence basis:</b>{' '}
          {(step.evidenceBasis || []).map((item) => `${item.source}: ${(item.fields || []).join(', ')}`).join(' · ') ||
            'No prior evidence'}
        </div>
        {step.requiredIdentity && (
          <div style={{ marginTop: 4 }}>
            <b>Identity:</b> {step.requiredIdentity}
          </div>
        )}
        {step.safeOperation?.controlledObject && (
          <div style={{ marginTop: 4 }}>
            <b>Controlled role comparison:</b> owner {step.safeOperation.controlledObject.ownerLabel} → second identity{' '}
            {step.safeOperation.controlledObject.attackerLabel} · synthetic marker supplied
          </div>
        )}
        {step.safeOperation?.type === 'operator_review' && (
          <div style={{ marginTop: 4 }}>
            <b>Recommendation only:</b> {step.safeOperation.evidenceBasis || 'reviewer recommendation'} · no request was
            sent
          </div>
        )}
        {step.expectedImpact && (
          <div style={{ marginTop: 4 }}>
            <b>Expected impact:</b> {step.expectedImpact}
          </div>
        )}
        <div style={{ marginTop: 4 }}>
          <b>Stop condition:</b> {step.stopCondition}
        </div>
      </div>
      {step.reason && <div style={{ color: 'var(--text-2)', fontSize: 11, marginTop: 7 }}>Outcome: {step.reason}</div>}
      {step.result?.validatorStatus && (
        <div style={{ color: 'var(--text-2)', fontSize: 11, marginTop: 7 }}>
          Validator: {step.result.validatorStatus} · {step.result.requestCount || 0} requests · independent replay:{' '}
          {step.result.independentReplay ? 'yes' : 'no'}
        </div>
      )}
      {step.result?.agentTask === 'main_agent_followup' && (
        <div style={{ marginTop: 8, padding: 9, borderRadius: 7, background: 'var(--surface-2)' }}>
          <div style={{ fontSize: 10, fontWeight: 700, color: 'var(--orange, #d89b42)' }}>
            Main scan agent follow-up · unverified leads only
          </div>
          {step.result.agentSummary && (
            <p style={{ color: 'var(--text-2)', fontSize: 11, margin: '6px 0' }}>{step.result.agentSummary}</p>
          )}
          {(step.result.candidateFindings || []).map((finding, index) => (
            <div key={`${step.id}-lead-${index}`} style={{ fontSize: 10, color: 'var(--text-2)', marginTop: 5 }}>
              Lead: {finding.title} · {finding.severity} · {finding.confidence} · {finding.url}
              {finding.description ? <div>{finding.description}</div> : null}
            </div>
          ))}
          {(step.result.candidateEndpoints || []).map((endpoint, index) => (
            <div key={`${step.id}-endpoint-${index}`} style={{ fontSize: 10, color: 'var(--text-3)', marginTop: 4 }}>
              Endpoint: {endpoint.method} {endpoint.url} · params {(endpoint.params || []).join(', ') || 'none'}
            </div>
          ))}
          <div style={{ fontSize: 10, color: 'var(--text-3)', marginTop: 6 }}>
            {step.result.requestCount || 0} logged requests · {step.result.durationMs || 0} ms ·{' '}
            {(step.result.modelAttempts || [])
              .map((attempt) => `${attempt.provider}/${attempt.model} ${attempt.state}`)
              .join(' → ')}
          </div>
        </div>
      )}
      {step.result?.diagnostic && (
        <div style={{ color: 'var(--orange, #d89b42)', fontSize: 10, marginTop: 7 }}>
          Agent diagnostic: {step.result.diagnostic.code} · retryable: {step.result.diagnostic.retryable ? 'yes' : 'no'}
        </div>
      )}
      {step.result?.proof?.type && (
        <div style={{ color: 'var(--text-2)', fontSize: 11, marginTop: 5 }}>
          Structured proof: {step.result.proof.type} · confirmed: {step.result.proof.confirmed ? 'yes' : 'no'}
          {step.result.proof.marker_sha256 ? ` · canary SHA-256 ${step.result.proof.marker_sha256}` : ''}
          {step.result.proof.location ? ` · Location ${step.result.proof.location}` : ''}
          {step.result.proof.execution_marker ? ` · ${step.result.proof.execution_marker}` : ''}
        </div>
      )}
      {Array.isArray(step.result?.requests) &&
        step.result.requests.map((request, index) => (
          <div
            key={`${step.id}-${index}`}
            style={{ marginTop: 8, padding: 8, borderRadius: 6, background: 'var(--surface-2)', fontSize: 10 }}
          >
            <div style={{ overflowWrap: 'anywhere' }}>
              {request.url} · HTTP {request.status ?? 'no response'} · {request.length ?? 0} bytes
            </div>
            {request.body_preview && (
              <pre
                style={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere', margin: '6px 0 0', color: 'var(--text-2)' }}
              >
                {request.body_preview}
              </pre>
            )}
            {request.body_preview_redacted && (
              <div style={{ color: 'var(--text-3)', marginTop: 4 }}>
                Sensitive patterns were redacted before this preview was stored.
              </div>
            )}
          </div>
        ))}
      {Array.isArray(step.result?.scopeRequests) &&
        step.result.scopeRequests.map((request, index) => (
          <div key={`${step.id}-scope-${index}`} style={{ fontSize: 10, color: 'var(--text-3)', marginTop: 5 }}>
            {request.method || 'CONNECT'} {request.target} · {request.state || 'unknown'} ·{' '}
            {request.allowed ? 'allowed' : 'blocked'} · {request.status ?? 'no status'}
          </div>
        ))}
      {step.evidenceIds?.length > 0 && (
        <div style={{ color: 'var(--text-3)', fontSize: 10, marginTop: 6 }}>
          Evidence artifact IDs: {step.evidenceIds.join(', ')}
        </div>
      )}
    </article>
  );
}

const fieldStyle = {
  width: '100%',
  boxSizing: 'border-box',
  padding: '8px 9px',
  border: '1px solid var(--border)',
  borderRadius: 7,
  color: 'var(--text-1)',
  background: 'var(--surface)',
  fontSize: 12,
};
