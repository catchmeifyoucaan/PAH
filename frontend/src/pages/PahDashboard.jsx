import { Link, useParams, useNavigate } from 'react-router-dom';
import { api } from '../api/client.js';
import { useFetch } from '../lib/useFetch.js';
import { usePageChrome } from '../context/ui.jsx';
import { ErrorState, Spinner, Button } from '../components/ui.jsx';
import { useState } from 'react';

// ── State machine visualization ──────────────────────────────────────────────

const STATE_ORDER = [
  'candidate',
  'static_signal',
  'runtime_confirmed',
  'production_exploitable',
  'reportable',
  'payable',
  'submission_ready',
];

const STATE_COLORS = {
  candidate: 'var(--text-3)',
  static_signal: 'var(--pend)',
  runtime_confirmed: 'var(--run)',
  production_exploitable: '#f59e0b',
  reportable: '#8b5cf6',
  payable: '#06b6d4',
  submission_ready: 'var(--accent)',
};

const DEPTH_LABELS = {
  untouched: { label: 'Untouched', color: 'var(--text-3)' },
  shallow: { label: 'Shallow', color: 'var(--pend)' },
  medium: { label: 'Medium', color: '#f59e0b' },
  deep: { label: 'Deep', color: 'var(--run)' },
  skipped: { label: 'Skipped', color: 'var(--text-3)' },
};

// ── Campaign Detail Page ─────────────────────────────────────────────────────

export default function PahDashboard() {
  usePageChrome([{ label: 'PAH', active: !useParams().campaignId }], null, []);
  const { campaignId } = useParams();
  const navigate = useNavigate();

  if (!campaignId) return <CampaignList onSelect={(id) => navigate(`/pah/campaigns/${id}`)} />;
  return <CampaignDetail campaignId={campaignId} />;
}

function CampaignList({ onSelect }) {
  const { data, loading, error, reload } = useFetch(() => api.pahCampaigns(), []);

  return (
    <div style={{ padding: '30px 32px', maxWidth: 1180 }}>
      <Header />
      {loading && <Spinner />}
      {error && <ErrorState error={error} onRetry={reload} />}
      {data && (
        <div style={{ display: 'grid', gap: 12 }}>
          {data.map((campaign) => {
            const cov = campaign.coverage || {};
            const total = cov.total || 0;
            const pct = total > 0 ? Math.round(((cov.deep + cov.medium) / total) * 100) : 0;
            return (
              <button
                key={campaign.id}
                type="button"
                onClick={() => onSelect(campaign.id)}
                style={{
                  display: 'block',
                  width: '100%',
                  textAlign: 'left',
                  padding: 18,
                  border: '1px solid var(--border)',
                  borderRadius: 12,
                  background: 'var(--surface)',
                  color: 'inherit',
                  textDecoration: 'none',
                  cursor: 'pointer',
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', gap: 16, alignItems: 'center' }}>
                  <div>
                    <strong>{campaign.config?.workflowName || `Campaign #${campaign.id}`}</strong>
                    <span
                      className="mono"
                      style={{
                        marginLeft: 12,
                        color: campaign.status === 'active' ? 'var(--run)' : 'var(--text-3)',
                        fontSize: 12,
                      }}
                    >
                      {campaign.status}
                    </span>
                  </div>
                  <span className="mono" style={{ color: 'var(--text-2)', fontSize: 12 }}>
                    scan {campaign.scanId} · {campaign.mode}
                  </span>
                </div>
                <div style={{ display: 'flex', gap: 20, marginTop: 10, fontSize: 13 }}>
                  <span>{campaign.targetCount || 0} targets</span>
                  <span>{campaign.chainCount || 0} chains</span>
                  <span>{campaign.findingCount || 0} findings</span>
                  <span>{campaign.artifactCount || 0} artifacts</span>
                  <span style={{ color: total && pct > 50 ? 'var(--run)' : 'var(--text-2)' }}>
                    {total ? `${pct}% covered` : 'coverage not mapped'}
                  </span>
                </div>
                {total > 0 && (
                  <div style={{ marginTop: 8, display: 'flex', gap: 4, alignItems: 'center' }}>
                    <div
                      style={{
                        flex: 1,
                        height: 4,
                        borderRadius: 2,
                        background: 'var(--surface-2)',
                        overflow: 'hidden',
                      }}
                    >
                      <div
                        style={{
                          height: '100%',
                          width: `${pct}%`,
                          background: 'var(--run)',
                          borderRadius: 2,
                        }}
                      />
                    </div>
                    <span className="mono" style={{ fontSize: 10, color: 'var(--text-3)' }}>
                      deep: {cov.deep} · medium: {cov.medium} · shallow: {cov.shallow} · untouched: {cov.untouched}
                    </span>
                  </div>
                )}
              </button>
            );
          })}
          {!data.length && <div style={{ color: 'var(--text-2)', padding: 20 }}>No PAH campaigns yet.</div>}
        </div>
      )}
    </div>
  );
}

function Header() {
  return (
    <>
      <div className="mono" style={{ fontSize: 12, color: 'var(--text-2)' }}>
        EVIDENCE CONTROL PLANE
      </div>
      <div style={{ fontSize: 27, fontWeight: 600, margin: '4px 0 24px' }}>Perfect Audit Harness</div>
    </>
  );
}

function MetricBox({ label, value, color, sub }) {
  return (
    <div
      style={{
        padding: '14px 16px',
        border: '1px solid var(--border)',
        borderRadius: 10,
        background: 'var(--surface)',
      }}
    >
      <div
        className="mono"
        style={{ color: 'var(--text-2)', fontSize: 10, letterSpacing: '0.05em', textTransform: 'uppercase' }}
      >
        {label}
      </div>
      <div style={{ fontSize: 24, fontWeight: 600, marginTop: 4, color: color || 'var(--text)' }}>{value}</div>
      {sub && (
        <div className="mono" style={{ fontSize: 11, color: 'var(--text-3)', marginTop: 2 }}>
          {sub}
        </div>
      )}
    </div>
  );
}

// ── Tabs ─────────────────────────────────────────────────────────────────────

function Tabs({ tabs, active, onChange }) {
  return (
    <div style={{ display: 'flex', gap: 2, borderBottom: '1px solid var(--border)', marginBottom: 20 }}>
      {tabs.map((tab) => (
        <button
          key={tab.key}
          type="button"
          onClick={() => onChange(tab.key)}
          style={{
            padding: '10px 16px',
            border: 'none',
            borderBottom: active === tab.key ? '2px solid var(--accent)' : '2px solid transparent',
            background: 'transparent',
            color: active === tab.key ? 'var(--text)' : 'var(--text-2)',
            fontSize: 13,
            fontWeight: active === tab.key ? 600 : 400,
            cursor: 'pointer',
          }}
        >
          {tab.label}
          {tab.count !== undefined && (
            <span className="mono" style={{ marginLeft: 6, fontSize: 11, color: 'var(--text-3)' }}>
              {tab.count}
            </span>
          )}
        </button>
      ))}
    </div>
  );
}

// ── Campaign Detail ──────────────────────────────────────────────────────────

function CampaignDetail({ campaignId }) {
  const [activeTab, setActiveTab] = useState('overview');
  const [autoPromoteStatus, setAutoPromoteStatus] = useState(null);

  const { data, loading, error, reload } = useFetch(() => api.pahCampaignDetail(campaignId), [campaignId]);

  if (loading)
    return (
      <div style={{ padding: 30 }}>
        <Spinner />
      </div>
    );
  if (error)
    return (
      <div style={{ padding: 30 }}>
        <ErrorState error={error} onRetry={reload} />
      </div>
    );
  if (!data) return null;

  const tabs = [
    { key: 'overview', label: 'Overview' },
    { key: 'targets', label: 'Targets', count: data.targets?.length || 0 },
    { key: 'findings', label: 'Findings', count: Object.values(data.stateBreakdown || {}).reduce((a, b) => a + b, 0) },
    { key: 'chains', label: 'Chains', count: data.chains?.length || 0 },
    { key: 'evidence', label: 'Evidence' },
    { key: 'integrity', label: 'Integrity' },
    { key: 'verification', label: 'Verification' },
    { key: 'compose', label: 'Chaining' },
    { key: 'narrow', label: 'Narrow' },
    { key: 'benchmark', label: 'Benchmark' },
    { key: 'improve', label: 'Improve' },
    { key: 'artifacts', label: 'Artifacts' },
    { key: 'fork', label: 'Fork' },
    { key: 'learning', label: 'Learning' },
  ];

  const handleAutoPromote = async () => {
    setAutoPromoteStatus('running');
    try {
      const res = await api.post(`/pah/auto-promote/${data.scanId}`);
      setAutoPromoteStatus(`Promoted: ${res.promoted}/${res.total} findings`);
      reload();
    } catch (err) {
      setAutoPromoteStatus(`Error: ${err.message}`);
    }
  };

  return (
    <div style={{ padding: '30px 32px', maxWidth: 1180 }}>
      <div style={{ marginBottom: 20 }}>
        <Link to="/pah" style={{ color: 'var(--text-2)', fontSize: 13, textDecoration: 'none' }}>
          ← Campaigns
        </Link>
      </div>

      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 16 }}>
        <div>
          <div style={{ fontSize: 24, fontWeight: 600 }}>{data.config?.workflowName || `Campaign #${campaignId}`}</div>
          <div className="mono" style={{ color: 'var(--text-2)', fontSize: 12, marginTop: 4 }}>
            scan {data.scanId} · {data.mode} · started {new Date(data.startedAt).toLocaleDateString()}
            {data.completedAt && ` · completed ${new Date(data.completedAt).toLocaleDateString()}`}
          </div>
        </div>
        <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
          <span
            className="mono"
            style={{
              padding: '4px 10px',
              borderRadius: 6,
              fontSize: 11,
              fontWeight: 600,
              background: data.status === 'active' ? 'var(--run-bg)' : 'var(--surface-2)',
              color: data.status === 'active' ? 'var(--run)' : 'var(--text-3)',
            }}
          >
            {data.status}
          </span>
          <Button variant="subtle" onClick={handleAutoPromote} disabled={autoPromoteStatus === 'running'}>
            {autoPromoteStatus === 'running' ? 'Promoting...' : 'Auto-promote findings'}
          </Button>
          <Button variant="ghost" onClick={reload}>
            Refresh
          </Button>
        </div>
      </div>

      {autoPromoteStatus && autoPromoteStatus !== 'running' && (
        <div
          style={{ marginTop: 10, padding: '8px 12px', borderRadius: 8, background: 'var(--surface-2)', fontSize: 12 }}
        >
          {autoPromoteStatus}
        </div>
      )}

      <Tabs tabs={tabs} active={activeTab} onChange={setActiveTab} />

      {activeTab === 'overview' && <OverviewTab data={data} />}
      {activeTab === 'targets' && <TargetsTab targets={data.targets || []} />}
      {activeTab === 'findings' && <FindingsTab campaignId={campaignId} data={data} />}
      {activeTab === 'chains' && <ChainsTab chains={data.chains || []} />}
      {activeTab === 'evidence' && <EvidenceTab campaignId={campaignId} scanId={data.scanId} />}
      {activeTab === 'integrity' && <IntegrityTab campaignId={campaignId} scanId={data.scanId} />}
      {activeTab === 'verification' && <VerificationTab scanId={data.scanId} />}
      {activeTab === 'compose' && <ComposeTab campaignId={campaignId} />}
      {activeTab === 'narrow' && <NarrowTab campaignId={campaignId} scanId={data.scanId} />}
      {activeTab === 'benchmark' && <BenchmarkTab campaignId={campaignId} scanId={data.scanId} />}
      {activeTab === 'improve' && <ImproveTab campaignId={campaignId} scanId={data.scanId} />}
      {activeTab === 'artifacts' && <ArtifactsTab campaignId={campaignId} scanId={data.scanId} />}
      {activeTab === 'fork' && <ForkTab campaignId={campaignId} scanId={data.scanId} />}
      {activeTab === 'learning' && <LearningTab campaignId={campaignId} scanId={data.scanId} />}
    </div>
  );
}

// ── Overview Tab ─────────────────────────────────────────────────────────────

function OverviewTab({ data }) {
  const cov = data.coverage || {};
  const sbr = data.stateBreakdown || {};

  return (
    <div style={{ display: 'grid', gap: 20 }}>
      {/* Metric cards */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))', gap: 12 }}>
        <MetricBox
          label={cov.web ? 'Routes / operations' : 'Targets'}
          value={cov.total || 0}
          sub={
            cov.web
              ? `${cov.surfaceKinds?.web_route || 0} routes · ${cov.surfaceKinds?.api_operation || 0} API operations`
              : 'Components analyzed'
          }
        />
        <MetricBox
          label="Coverage"
          value={cov.total ? `${Math.round((((cov.deep || 0) + (cov.medium || 0)) / cov.total) * 100)}%` : '0%'}
          color="var(--run)"
          sub={`${cov.deep || 0} deep · ${cov.medium || 0} medium · ${cov.shallow || 0} shallow`}
        />
        <MetricBox
          label="Findings"
          value={Object.values(sbr).reduce((a, b) => a + b, 0)}
          sub={Object.entries(sbr)
            .map(([state, count]) => `${state}: ${count}`)
            .join(' · ')}
        />
        <MetricBox label="Chains" value={data.chains?.length || 0} sub="Exploit compositions" />
      </div>

      {cov.web && (
        <div style={{ padding: 16, border: '1px solid var(--border)', borderRadius: 10, background: 'var(--surface)' }}>
          <div
            className="mono"
            style={{
              fontSize: 10,
              color: 'var(--text-2)',
              textTransform: 'uppercase',
              letterSpacing: '0.05em',
              marginBottom: 8,
            }}
          >
            Web2 coverage and evidence
          </div>
          <div style={{ color: 'var(--text-2)', fontSize: 12 }}>
            {cov.roles?.length || 0} roles exercised ·{' '}
            {cov.configuredRoles?.filter((role) => role.status === 'ready').length || 0}/
            {cov.configuredRoles?.length || 0} configured roles ready · {cov.tasks?.done || 0} tasks done ·{' '}
            {cov.tasks?.no_signal || 0} no-signal · {cov.tasks?.blocked_by_scope || 0} scope-blocked.
          </div>
          <div style={{ color: 'var(--text-3)', fontSize: 12, marginTop: 6 }}>
            Web proof is stored as deterministic HTTP capture and linked, operator-attested report gates. No gate
            implies a Foundry fork or a request replay unless its artifact says so.
          </div>
        </div>
      )}

      {/* Depth distribution bar */}
      {cov.total > 0 && (
        <div style={{ padding: 16, border: '1px solid var(--border)', borderRadius: 10, background: 'var(--surface)' }}>
          <div
            className="mono"
            style={{
              fontSize: 10,
              color: 'var(--text-2)',
              textTransform: 'uppercase',
              letterSpacing: '0.05em',
              marginBottom: 10,
            }}
          >
            Depth Distribution
          </div>
          <div style={{ display: 'flex', gap: 4, height: 24, borderRadius: 6, overflow: 'hidden' }}>
            {['deep', 'medium', 'shallow', 'untouched', 'skipped'].map((depth) => {
              const count = cov[depth] || 0;
              if (count === 0) return null;
              const pct = (count / cov.total) * 100;
              const info = DEPTH_LABELS[depth] || {};
              return (
                <div
                  key={depth}
                  style={{
                    width: `${pct}%`,
                    minWidth: 4,
                    background: info.color || 'var(--surface-2)',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    fontSize: 10,
                    color: '#fff',
                    fontWeight: 600,
                  }}
                  title={`${info.label}: ${count} (${Math.round(pct)}%)`}
                >
                  {pct > 10 ? `${Math.round(pct)}%` : ''}
                </div>
              );
            })}
          </div>
          <div style={{ display: 'flex', gap: 16, marginTop: 8, flexWrap: 'wrap' }}>
            {['deep', 'medium', 'shallow', 'untouched', 'skipped'].map((depth) => {
              const info = DEPTH_LABELS[depth] || {};
              return (
                <span
                  key={depth}
                  className="mono"
                  style={{ fontSize: 11, color: 'var(--text-3)', display: 'flex', alignItems: 'center', gap: 4 }}
                >
                  <span style={{ width: 8, height: 8, borderRadius: 2, background: info.color }} />
                  {info.label}: {cov[depth] || 0}
                </span>
              );
            })}
          </div>
        </div>
      )}

      {/* State machine progress */}
      {Object.keys(sbr).length > 0 && (
        <div style={{ padding: 16, border: '1px solid var(--border)', borderRadius: 10, background: 'var(--surface)' }}>
          <div
            className="mono"
            style={{
              fontSize: 10,
              color: 'var(--text-2)',
              textTransform: 'uppercase',
              letterSpacing: '0.05em',
              marginBottom: 12,
            }}
          >
            Finding State Machine
          </div>
          <div style={{ display: 'flex', gap: 4, alignItems: 'center', flexWrap: 'wrap' }}>
            {STATE_ORDER.map((state, idx) => {
              const count = sbr[state] || 0;
              const color = STATE_COLORS[state] || 'var(--text-3)';
              return (
                <div key={state} style={{ display: 'flex', alignItems: 'center', gap: 2 }}>
                  <div
                    style={{
                      padding: '6px 12px',
                      borderRadius: 6,
                      background: count > 0 ? color : 'var(--surface-2)',
                      color: count > 0 ? '#fff' : 'var(--text-3)',
                      fontSize: 12,
                      fontWeight: count > 0 ? 600 : 400,
                      opacity: count > 0 ? 1 : 0.5,
                    }}
                  >
                    {state.replace('_', ' ')}
                    {count > 0 && (
                      <span className="mono" style={{ marginLeft: 4, fontSize: 10 }}>
                        ({count})
                      </span>
                    )}
                  </div>
                  {idx < STATE_ORDER.length - 1 && (
                    <span className="mono" style={{ color: 'var(--text-3)', fontSize: 10, margin: '0 2px' }}>
                      →
                    </span>
                  )}
                </div>
              );
            })}
          </div>
          {sbr.rejected && (
            <div style={{ marginTop: 8 }}>
              <span className="mono" style={{ fontSize: 11, color: 'var(--text-3)' }}>
                Terminal demotions: rejected ({sbr.rejected})
                {sbr.research_lead ? ` · research_lead (${sbr.research_lead})` : ''}
                {sbr.by_design ? ` · by_design (${sbr.by_design})` : ''}
                {sbr.parked_advisory ? ` · parked_advisory (${sbr.parked_advisory})` : ''}
              </span>
            </div>
          )}
          {cov.web && (
            <div style={{ marginTop: 10, color: 'var(--text-2)', fontSize: 12 }}>
              Web2 proof uses captured deterministic HTTP evidence, then operator-attested path and program checks. A
              captured request is not represented as a replay.
            </div>
          )}
        </div>
      )}
    </div>
  );
}

// ── Targets Tab ──────────────────────────────────────────────────────────────

function TargetsTab({ targets }) {
  if (!targets.length) {
    return (
      <div style={{ color: 'var(--text-2)', padding: 20 }}>
        No targets yet. Targets are populated as the scan progresses through phases.
      </div>
    );
  }

  const isWeb = targets.some((target) => Boolean(target.surfaceKind));
  return (
    <div style={{ overflowX: 'auto' }}>
      <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 12 }}>
        <thead>
          <tr style={{ borderBottom: '1px solid var(--border)' }}>
            <th
              className="mono"
              style={{ textAlign: 'left', padding: '8px 10px', color: 'var(--text-2)', fontWeight: 400 }}
            >
              {isWeb ? 'Route / operation' : 'Component'}
            </th>
            {isWeb && (
              <th
                className="mono"
                style={{ textAlign: 'left', padding: '8px 10px', color: 'var(--text-2)', fontWeight: 400 }}
              >
                Surface / scope
              </th>
            )}
            <th
              className="mono"
              style={{ textAlign: 'left', padding: '8px 10px', color: 'var(--text-2)', fontWeight: 400 }}
            >
              Depth
            </th>
            {isWeb && (
              <th
                className="mono"
                style={{ textAlign: 'left', padding: '8px 10px', color: 'var(--text-2)', fontWeight: 400 }}
              >
                Roles / tasks
              </th>
            )}
            <th
              className="mono"
              style={{ textAlign: 'right', padding: '8px 10px', color: 'var(--text-2)', fontWeight: 400 }}
            >
              Est. LOC
            </th>
            <th
              className="mono"
              style={{ textAlign: 'left', padding: '8px 10px', color: 'var(--text-2)', fontWeight: 400 }}
            >
              Invariants
            </th>
            <th
              className="mono"
              style={{ textAlign: 'left', padding: '8px 10px', color: 'var(--text-2)', fontWeight: 400 }}
            >
              Findings
            </th>
            <th
              className="mono"
              style={{ textAlign: 'left', padding: '8px 10px', color: 'var(--text-2)', fontWeight: 400 }}
            >
              Notes
            </th>
          </tr>
        </thead>
        <tbody>
          {targets.map((t) => {
            const depthInfo = DEPTH_LABELS[t.depth] || {};
            return (
              <tr key={t.id} style={{ borderBottom: '1px solid var(--border-2)' }}>
                <td style={{ padding: '10px', fontWeight: 500 }}>{t.component}</td>
                {isWeb && (
                  <td style={{ padding: '10px' }}>
                    <span>{t.surfaceKind === 'api_operation' ? 'API' : 'Web route'}</span>
                    <span
                      className="mono"
                      style={{
                        display: 'block',
                        color: t.scopeState === 'attackable' ? 'var(--run)' : 'var(--text-3)',
                        marginTop: 3,
                      }}
                    >
                      {t.scopeState}
                    </span>
                  </td>
                )}
                <td style={{ padding: '10px' }}>
                  <span
                    className="mono"
                    style={{
                      padding: '2px 6px',
                      borderRadius: 4,
                      fontSize: 11,
                      background: depthInfo.color ? `${depthInfo.color}20` : 'var(--surface-2)',
                      color: depthInfo.color || 'var(--text)',
                    }}
                  >
                    {depthInfo.label || t.depth}
                  </span>
                </td>
                {isWeb && (
                  <td style={{ padding: '10px' }}>
                    <span>{t.rolesTested?.length ? t.rolesTested.join(', ') : 'none completed'}</span>
                    <span className="mono" style={{ display: 'block', color: 'var(--text-3)', marginTop: 3 }}>
                      planned: {t.rolesPlanned?.join(', ') || 'none'} · {t.completedTaskCount || 0}/{t.taskCount || 0}{' '}
                      tasks · {t.skippedTaskCount || 0} skipped
                    </span>
                  </td>
                )}
                <td style={{ padding: '10px', textAlign: 'right' }} className="mono">
                  {t.estLoc || '-'}
                </td>
                <td
                  style={{
                    padding: '10px',
                    maxWidth: 200,
                    overflow: 'hidden',
                    textOverflow: 'ellipsis',
                    whiteSpace: 'nowrap',
                  }}
                >
                  {t.invariants || '-'}
                </td>
                <td style={{ padding: '10px' }}>{t.findings || '-'}</td>
                <td
                  style={{
                    padding: '10px',
                    maxWidth: 150,
                    overflow: 'hidden',
                    textOverflow: 'ellipsis',
                    whiteSpace: 'nowrap',
                  }}
                >
                  {t.notes || '-'}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

// ── Findings Tab ─────────────────────────────────────────────────────────────

function FindingsTab({ campaignId }) {
  const { data: findings, loading, error } = useFetch(() => api.pahCampaignFindings(campaignId), [campaignId]);

  if (loading) return <Spinner />;
  if (error) return <ErrorState error={error} />;

  if (!findings?.length) {
    return (
      <div style={{ color: 'var(--text-2)', padding: 20 }}>
        No findings yet. Findings appear as the scan completes phases and auto-promotion runs.
      </div>
    );
  }

  return (
    <div style={{ overflowX: 'auto' }}>
      <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 12 }}>
        <thead>
          <tr style={{ borderBottom: '1px solid var(--border)' }}>
            <th
              className="mono"
              style={{ textAlign: 'left', padding: '8px 10px', color: 'var(--text-2)', fontWeight: 400 }}
            >
              ID
            </th>
            <th
              className="mono"
              style={{ textAlign: 'left', padding: '8px 10px', color: 'var(--text-2)', fontWeight: 400 }}
            >
              Title
            </th>
            <th
              className="mono"
              style={{ textAlign: 'left', padding: '8px 10px', color: 'var(--text-2)', fontWeight: 400 }}
            >
              State
            </th>
            <th
              className="mono"
              style={{ textAlign: 'left', padding: '8px 10px', color: 'var(--text-2)', fontWeight: 400 }}
            >
              Chain
            </th>
            <th
              className="mono"
              style={{ textAlign: 'left', padding: '8px 10px', color: 'var(--text-2)', fontWeight: 400 }}
            >
              Rank
            </th>
            <th
              className="mono"
              style={{ textAlign: 'left', padding: '8px 10px', color: 'var(--text-2)', fontWeight: 400 }}
            >
              Artifacts
            </th>
          </tr>
        </thead>
        <tbody>
          {findings.map((f) => {
            const stateColor = STATE_COLORS[f.pahState] || 'var(--text-3)';
            const jsonTitle = f.jsonAnswer?.title || f.jsonAnswer?.description || `Finding #${f.id}`;
            return (
              <tr key={f.id} style={{ borderBottom: '1px solid var(--border-2)' }}>
                <td className="mono" style={{ padding: '10px', color: 'var(--text-2)' }}>
                  #{f.id}
                </td>
                <td
                  style={{
                    padding: '10px',
                    maxWidth: 300,
                    overflow: 'hidden',
                    textOverflow: 'ellipsis',
                    whiteSpace: 'nowrap',
                  }}
                >
                  {typeof jsonTitle === 'string' ? jsonTitle : JSON.stringify(jsonTitle).slice(0, 60)}
                </td>
                <td style={{ padding: '10px' }}>
                  <span
                    className="mono"
                    style={{
                      padding: '2px 8px',
                      borderRadius: 4,
                      fontSize: 11,
                      fontWeight: 600,
                      background: `${stateColor}20`,
                      color: stateColor,
                    }}
                  >
                    {f.pahState}
                  </span>
                </td>
                <td style={{ padding: '10px' }} className="mono">
                  {f.pahChainId ? `#${f.pahChainId}` : '-'}
                </td>
                <td style={{ padding: '10px' }} className="mono">
                  {f.rank ?? '-'}
                </td>
                <td style={{ padding: '10px' }}>
                  <FindingsArtifactLink vulnerabilityId={f.id} />
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

function FindingsArtifactLink({ vulnerabilityId }) {
  const { data } = useFetch(() => api.pahVulnerabilityArtifacts(vulnerabilityId), [vulnerabilityId]);
  if (!data?.length)
    return (
      <span className="mono" style={{ color: 'var(--text-3)', fontSize: 11 }}>
        none
      </span>
    );
  const webCaptures = data.filter((artifact) => artifact.kind === 'web_validation');
  const webGates = data.filter(
    (artifact) =>
      ['production_path', 'reportability', 'payability'].includes(artifact.kind) &&
      artifact.payload?.proofType === 'web'
  );
  if (webCaptures.length || webGates.length) {
    return (
      <span className="mono" style={{ color: 'var(--accent)', fontSize: 11 }}>
        {data.length} artifact{data.length !== 1 ? 's' : ''}
        <span style={{ display: 'block', color: 'var(--text-2)', marginTop: 3 }}>
          {webCaptures.map((artifact) => `HTTP capture: ${artifact.status}, not replayed`).join(' · ')}
          {webGates
            .map((artifact) => `${artifact.kind.replace('_', ' ')}: ${artifact.status} (operator-attested)`)
            .join(' · ')}
        </span>
      </span>
    );
  }
  return (
    <span className="mono" style={{ color: 'var(--accent)', fontSize: 11 }}>
      {data.length} artifact{data.length !== 1 ? 's' : ''}
    </span>
  );
}

// ── Chains Tab ───────────────────────────────────────────────────────────────

function ChainsTab({ chains }) {
  if (!chains.length) {
    return (
      <div style={{ color: 'var(--text-2)', padding: 20 }}>
        No exploit chains yet. Chains are composed from runtime-confirmed findings.
      </div>
    );
  }

  return (
    <div style={{ display: 'grid', gap: 12 }}>
      {chains.map((chain) => (
        <div
          key={chain.id}
          style={{
            padding: 16,
            border: '1px solid var(--border)',
            borderRadius: 10,
            background: 'var(--surface)',
          }}
        >
          <div style={{ display: 'flex', justifyContent: 'space-between', gap: 12, alignItems: 'center' }}>
            <div>
              <strong>{chain.name}</strong>
              <span
                className="mono"
                style={{
                  marginLeft: 10,
                  padding: '2px 6px',
                  borderRadius: 4,
                  fontSize: 11,
                  background: chain.state === 'runtime_confirmed' ? 'var(--run-bg)' : 'var(--surface-2)',
                  color: chain.state === 'runtime_confirmed' ? 'var(--run)' : 'var(--text-3)',
                }}
              >
                {chain.state || 'draft'}
              </span>
            </div>
            {chain.severity && (
              <span
                className="mono"
                style={{
                  padding: '2px 8px',
                  borderRadius: 4,
                  fontSize: 11,
                  fontWeight: 600,
                  background:
                    chain.severity === 'critical'
                      ? '#dc262620'
                      : chain.severity === 'high'
                        ? '#f59e0b20'
                        : 'var(--surface-2)',
                  color:
                    chain.severity === 'critical' ? '#dc2626' : chain.severity === 'high' ? '#f59e0b' : 'var(--text)',
                }}
              >
                {chain.severity.toUpperCase()}
              </span>
            )}
          </div>
          {chain.description && (
            <div style={{ fontSize: 13, color: 'var(--text-2)', marginTop: 8 }}>{chain.description}</div>
          )}
          {chain.preconditions?.length > 0 && (
            <div style={{ marginTop: 8 }}>
              <span className="mono" style={{ fontSize: 10, color: 'var(--text-3)', textTransform: 'uppercase' }}>
                Preconditions
              </span>
              <ul style={{ margin: '4px 0 0', paddingLeft: 20, fontSize: 12 }}>
                {chain.preconditions.map((p, idx) => (
                  <li key={idx} style={{ color: 'var(--text-2)' }}>
                    {typeof p === 'string' ? p : p.description || JSON.stringify(p)}
                  </li>
                ))}
              </ul>
            </div>
          )}
          {chain.exploitFlow && (
            <div style={{ marginTop: 8 }}>
              <span className="mono" style={{ fontSize: 10, color: 'var(--text-3)', textTransform: 'uppercase' }}>
                Exploit Flow
              </span>
              <div style={{ fontSize: 12, color: 'var(--text-2)', marginTop: 2, whiteSpace: 'pre-wrap' }}>
                {typeof chain.exploitFlow === 'string' ? chain.exploitFlow : JSON.stringify(chain.exploitFlow, null, 2)}
              </div>
            </div>
          )}
          {chain.vulnerabilityCount > 0 && (
            <div className="mono" style={{ fontSize: 11, color: 'var(--accent)', marginTop: 8 }}>
              {chain.vulnerabilityCount} vulnerabilities in chain
            </div>
          )}
        </div>
      ))}
    </div>
  );
}

// ── Evidence Tab ─────────────────────────────────────────────────────────────

function EvidenceTab({ scanId }) {
  const { data: evidenceStatus, loading, error, reload } = useFetch(
    () => api.get('/pah/auto-promote/status/' + scanId),
    [scanId]
  );

  return (
    <div style={{ display: 'grid', gap: 16 }}>
      {/* Evidence from all scan and PAH producers */}
      <div style={{ padding: 16, border: '1px solid var(--border)', borderRadius: 10, background: 'var(--surface)' }}>
        <div
          className="mono"
          style={{
            fontSize: 10,
            color: 'var(--text-2)',
            textTransform: 'uppercase',
            letterSpacing: '0.05em',
            marginBottom: 10,
          }}
        >
          Captured Artifacts
        </div>
        <div style={{ color: 'var(--text-2)', fontSize: 12, marginBottom: 12 }}>
          Includes evidence recorded by scan workflows, validators, and PAH promotion. Captured evidence is not
          automatically verified.
        </div>
        {loading ? (
          <Spinner />
        ) : error ? (
          <ErrorState error={error} onRetry={reload} />
        ) : !evidenceStatus?.totalArtifacts ? (
          <div style={{ color: 'var(--text-2)', fontSize: 13 }}>
            No captured artifacts for this scan yet. Run auto-promote from the campaign overview to create PAH artifacts.
          </div>
        ) : (
          <>
            <div style={{ display: 'flex', gap: 16, marginBottom: 12 }}>
              <MetricBox label="Total Artifacts" value={evidenceStatus.totalArtifacts} />
              <MetricBox
                label="By Kind"
                value={Object.entries(evidenceStatus.artifactKinds || {})
                  .map(([k, v]) => k + ': ' + v)
                  .join(' · ')}
              />
              <MetricBox
                label="By Producer"
                value={Object.entries(evidenceStatus.artifactProducers || {})
                  .map(([k, v]) => k + ': ' + v)
                  .join(' · ')}
              />
            </div>
            {evidenceStatus.recentArtifacts?.length > 0 && (
              <div style={{ fontSize: 12 }}>
                <div className="mono" style={{ color: 'var(--text-3)', marginBottom: 6 }}>
                  Latest recorded:
                </div>
                {evidenceStatus.recentArtifacts.map((a) => (
                  <div
                    key={a.id}
                    style={{ display: 'flex', gap: 12, padding: '4px 0', borderBottom: '1px solid var(--border-2)' }}
                  >
                    <span className="mono" style={{ color: 'var(--text-3)' }}>
                      #{a.id}
                    </span>
                    <span style={{ color: 'var(--text)' }}>{a.kind}</span>
                    <span className="mono" style={{ color: 'var(--text-2)' }}>
                      {a.producer}
                    </span>
                    <span className="mono" style={{ color: a.status === 'verified' ? 'var(--run)' : 'var(--text-3)' }}>
                      {a.status}
                    </span>
                    {a.vulnerabilityId && (
                      <span className="mono" style={{ color: 'var(--accent)' }}>
                        {'→ vuln #' + a.vulnerabilityId}
                      </span>
                    )}
                  </div>
                ))}
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
}

// ── Integrity Tab ────────────────────────────────────────────────────────────

function IntegrityTab({ campaignId }) {
  const [running, setRunning] = useState(false);
  const [result, setResult] = useState(null);

  const handleCheck = async () => {
    setRunning(true);
    setResult(null);
    try {
      const res = await api.post(`/pah/integrity/${campaignId}`);
      setResult(res);
    } catch (err) {
      setResult({ error: err.message });
    } finally {
      setRunning(false);
    }
  };

  return (
    <div style={{ display: 'grid', gap: 16 }}>
      <div style={{ padding: 16, border: '1px solid var(--border)', borderRadius: 10, background: 'var(--surface)' }}>
        <div
          className="mono"
          style={{
            fontSize: 10,
            color: 'var(--text-2)',
            textTransform: 'uppercase',
            letterSpacing: '0.05em',
            marginBottom: 10,
          }}
        >
          Program Snapshot Integrity
        </div>
        <div style={{ fontSize: 13, color: 'var(--text-2)', marginBottom: 12 }}>
          Verifies that the checked-out commit matches the analyzed source, program snapshots are unmodified, and the
          source URL aligns with the scanned repository.
        </div>
        <Button variant="primary" onClick={handleCheck} disabled={running}>
          {running ? 'Running...' : 'Run Integrity Check'}
        </Button>
      </div>

      {result && result.error && (
        <div style={{ padding: 12, borderRadius: 8, background: 'var(--fail-bg)', color: 'var(--fail)', fontSize: 13 }}>
          {result.error}
        </div>
      )}

      {result && !result.error && (
        <>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 12 }}>
            <MetricBox label="Checks Passed" value={result.passed} color="var(--run)" />
            <MetricBox
              label="Checks Failed"
              value={result.failed}
              color={result.failed > 0 ? 'var(--fail)' : 'var(--text-3)'}
            />
            <MetricBox
              label="Overall"
              value={result.overallPassed ? 'PASSED' : 'FAILED'}
              color={result.overallPassed ? 'var(--run)' : 'var(--fail)'}
            />
          </div>

          <div style={{ display: 'grid', gap: 10 }}>
            {result.checks?.map((check, idx) => (
              <div
                key={idx}
                style={{
                  padding: 12,
                  border: '1px solid var(--border)',
                  borderRadius: 8,
                  background: check.passed ? 'var(--surface)' : 'var(--fail-bg)',
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  <span style={{ color: check.passed ? 'var(--run)' : 'var(--fail)', fontSize: 16 }}>
                    {check.passed ? '✓' : '✗'}
                  </span>
                  <strong style={{ fontSize: 13 }}>{check.name}</strong>
                </div>
                <ul style={{ margin: '6px 0 0', paddingLeft: 24, fontSize: 12, color: 'var(--text-2)' }}>
                  {check.details.map((d, i) => (
                    <li key={i}>{d}</li>
                  ))}
                </ul>
                {check.warnings?.length > 0 && (
                  <div
                    style={{
                      marginTop: 6,
                      padding: '6px 10px',
                      borderRadius: 6,
                      background: 'var(--pend-bg)',
                      fontSize: 12,
                      color: 'var(--pend)',
                    }}
                  >
                    {check.warnings.map((w, i) => (
                      <div key={i}>⚠ {w}</div>
                    ))}
                  </div>
                )}
              </div>
            ))}
          </div>
        </>
      )}
    </div>
  );
}

// ── Verification Tab ─────────────────────────────────────────────────────────

function VerificationTab({ scanId }) {
  const { data: pendingData } = useFetch(() => api.get('/pah/verify/pending/' + scanId), [scanId]);

  return (
    <div style={{ display: 'grid', gap: 16 }}>
      <div style={{ padding: 16, border: '1px solid var(--border)', borderRadius: 10, background: 'var(--surface)' }}>
        <div
          className="mono"
          style={{
            fontSize: 10,
            color: 'var(--text-2)',
            textTransform: 'uppercase',
            letterSpacing: '0.05em',
            marginBottom: 10,
          }}
        >
          Independent evidence verification
        </div>
        <div style={{ fontSize: 13, color: 'var(--text-2)' }}>
          Verification is performed by the trusted scan engine. It replays supported findings through the frozen scope
          proxy and records captured evidence. User-submitted commands and claimed results cannot mark a finding
          verified.
        </div>
      </div>

      <div style={{ padding: 16, border: '1px solid var(--border)', borderRadius: 10, background: 'var(--surface)' }}>
        <div
          className="mono"
          style={{
            fontSize: 10,
            color: 'var(--text-2)',
            textTransform: 'uppercase',
            letterSpacing: '0.05em',
            marginBottom: 10,
          }}
        >
          Legacy verification requests
        </div>
        {!pendingData?.length ? (
          <div style={{ color: 'var(--text-2)', fontSize: 13 }}>
            No legacy verification requests are waiting. Start Super Triager from a live Web2 finding to create a
            resumable, scope-pinned escalation case.
          </div>
        ) : (
          <div style={{ display: 'grid', gap: 8 }}>
            {pendingData.map((item) => (
              <div
                key={item.id}
                style={{ padding: 10, border: '1px solid var(--border-2)', borderRadius: 8, fontSize: 12 }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', gap: 10, flexWrap: 'wrap' }}>
                  <span>
                    Legacy request #{item.id} · {item.vulnerabilityState}
                  </span>
                  <Link to={'/scans/' + scanId + '/vulnerabilities/' + item.vulnerabilityId}>Open finding</Link>
                </div>
                <div style={{ color: 'var(--text-2)', marginTop: 4 }}>{item.findingTitle || 'Unnamed finding'}</div>
                <div style={{ color: 'var(--text-3)', fontSize: 11, marginTop: 3 }}>
                  Original artifact #{item.originalArtifactId || 'unknown'} · manual submission is disabled
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
// ── Chain Composition Tab ────────────────────────────────────────────────────

function ComposeTab({ campaignId }) {
  const [running, setRunning] = useState(false);
  const [result, setResult] = useState(null);
  const [saving, setSaving] = useState(null);

  const handleCompose = async () => {
    setRunning(true);
    setResult(null);
    try {
      const res = await api.post(`/pah/compose/${campaignId}`);
      setResult(res);
    } catch (err) {
      setResult({ error: err.message });
    } finally {
      setRunning(false);
    }
  };

  const handleSaveChain = async (chain, idx) => {
    setSaving(idx);
    try {
      await api.post('/pah/chains/propose', {
        campaignId,
        name: chain.name,
        description: chain.description,
        severity: chain.severity,
        preconditions: chain.preconditions,
        exploitFlow: chain.exploitFlow,
        findings: chain.findings,
      });
      setSaving(null);
      // Refresh
      handleCompose();
    } catch (err) {
      setSaving(null);
      alert(`Failed to save chain: ${err.message}`);
    }
  };

  return (
    <div style={{ display: 'grid', gap: 16 }}>
      <div style={{ padding: 16, border: '1px solid var(--border)', borderRadius: 10, background: 'var(--surface)' }}>
        <div
          className="mono"
          style={{
            fontSize: 10,
            color: 'var(--text-2)',
            textTransform: 'uppercase',
            letterSpacing: '0.05em',
            marginBottom: 10,
          }}
        >
          Exploit Chain Composition — Phase 6
        </div>
        <div style={{ fontSize: 13, color: 'var(--text-2)', marginBottom: 12 }}>
          Analyzes all runtime_confirmed findings and identifies compound exploit paths. "Low + Low = Critical if
          composable." Chains are scored by severity multiplier and estimated payout impact. Sherlock/C4-style — every
          chain lists preconditions and exact attack order.
        </div>
        <Button variant="primary" onClick={handleCompose} disabled={running}>
          {running ? 'Analyzing...' : 'Compose Chains'}
        </Button>
      </div>

      {result?.error && (
        <div style={{ padding: 12, borderRadius: 8, background: 'var(--fail-bg)', color: 'var(--fail)', fontSize: 13 }}>
          {result.error}
        </div>
      )}

      {result && !result.error && result.message && (
        <div
          style={{ padding: 12, borderRadius: 8, background: 'var(--surface-2)', fontSize: 13, color: 'var(--text-2)' }}
        >
          {result.message}
        </div>
      )}

      {result?.totalProposedChains > 0 && (
        <>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 12 }}>
            <MetricBox label="Findings Analyzed" value={result.totalFindings} />
            <MetricBox label="Pattern Chains" value={result.patternsMatched} color="var(--accent)" />
            <MetricBox label="State-Shared Chains" value={result.sharedStateChains} color="var(--run)" />
          </div>

          <div style={{ display: 'grid', gap: 12 }}>
            {result.chains.map((chain, idx) => (
              <div
                key={idx}
                style={{
                  padding: 16,
                  border: '1px solid var(--border)',
                  borderRadius: 10,
                  background: 'var(--surface)',
                  borderLeft: `4px solid ${
                    chain.severity === 'critical'
                      ? '#dc2626'
                      : chain.severity === 'high'
                        ? '#f59e0b'
                        : chain.severity === 'medium'
                          ? '#06b6d4'
                          : 'var(--text-3)'
                  }`,
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12 }}>
                  <div>
                    <strong style={{ fontSize: 14 }}>{chain.name}</strong>
                    <span
                      className="mono"
                      style={{
                        marginLeft: 10,
                        padding: '3px 8px',
                        borderRadius: 4,
                        fontSize: 11,
                        fontWeight: 600,
                        background:
                          chain.severity === 'critical'
                            ? '#dc262620'
                            : chain.severity === 'high'
                              ? '#f59e0b20'
                              : 'var(--surface-2)',
                        color:
                          chain.severity === 'critical'
                            ? '#dc2626'
                            : chain.severity === 'high'
                              ? '#f59e0b'
                              : 'var(--text)',
                      }}
                    >
                      {chain.severity.toUpperCase()}
                    </span>
                  </div>
                  <span className="mono" style={{ fontSize: 11, color: 'var(--text-3)' }}>
                    {chain.estimatedPayout}
                  </span>
                </div>

                <div style={{ fontSize: 13, color: 'var(--text-2)', marginTop: 8 }}>{chain.description}</div>

                {/* Attack Order */}
                <div style={{ marginTop: 10 }}>
                  <span className="mono" style={{ fontSize: 10, color: 'var(--text-3)', textTransform: 'uppercase' }}>
                    Attack Order
                  </span>
                  <div style={{ display: 'flex', gap: 6, marginTop: 4, flexWrap: 'wrap' }}>
                    {chain.attackOrder?.map((step, i) => (
                      <div
                        key={i}
                        style={{
                          display: 'flex',
                          alignItems: 'center',
                          gap: 4,
                          padding: '4px 8px',
                          borderRadius: 6,
                          background: 'var(--surface-2)',
                          fontSize: 11,
                        }}
                      >
                        <span className="mono" style={{ color: 'var(--accent)', fontWeight: 600 }}>
                          {step.step}.
                        </span>
                        <span style={{ color: 'var(--text-2)' }}>{step.title?.slice(0, 30)}</span>
                      </div>
                    ))}
                    {chain.contract && (
                      <div
                        style={{
                          padding: '4px 8px',
                          borderRadius: 6,
                          background: 'var(--run-bg)',
                          fontSize: 11,
                          color: 'var(--run)',
                        }}
                      >
                        shared: {chain.contract}
                      </div>
                    )}
                  </div>
                </div>

                {/* Preconditions */}
                {chain.preconditions?.length > 0 && (
                  <div style={{ marginTop: 8 }}>
                    <span className="mono" style={{ fontSize: 10, color: 'var(--text-3)', textTransform: 'uppercase' }}>
                      Preconditions
                    </span>
                    <ul style={{ margin: '4px 0 0', paddingLeft: 20, fontSize: 12, color: 'var(--text-2)' }}>
                      {chain.preconditions.map((p, i) => (
                        <li key={i}>{p}</li>
                      ))}
                    </ul>
                  </div>
                )}

                {/* Findings included */}
                <div style={{ marginTop: 8 }}>
                  <span className="mono" style={{ fontSize: 10, color: 'var(--text-3)', textTransform: 'uppercase' }}>
                    {chain.findings?.length || 0} findings
                  </span>
                  <div style={{ display: 'flex', gap: 4, marginTop: 4, flexWrap: 'wrap' }}>
                    {chain.findings?.map((f, i) => (
                      <span
                        key={i}
                        className="mono"
                        style={{
                          padding: '2px 6px',
                          borderRadius: 4,
                          fontSize: 10,
                          background: 'var(--surface-2)',
                          color: 'var(--text-3)',
                        }}
                      >
                        {f.severity} · {f.title?.slice(0, 24)}
                      </span>
                    ))}
                  </div>
                </div>

                {/* Exploit Flow */}
                {chain.exploitFlow && (
                  <div style={{ marginTop: 8 }}>
                    <span className="mono" style={{ fontSize: 10, color: 'var(--text-3)', textTransform: 'uppercase' }}>
                      Exploit Flow
                    </span>
                    <pre
                      style={{
                        margin: '4px 0 0',
                        fontSize: 11,
                        color: 'var(--text-2)',
                        whiteSpace: 'pre-wrap',
                        fontFamily: 'inherit',
                      }}
                    >
                      {chain.exploitFlow}
                    </pre>
                  </div>
                )}

                <div style={{ marginTop: 10 }}>
                  <Button
                    variant="primary"
                    onClick={() => handleSaveChain(chain, idx)}
                    disabled={saving === idx}
                    style={{ fontSize: 12 }}
                  >
                    {saving === idx ? 'Saving...' : 'Save as Chain'}
                  </Button>
                </div>
              </div>
            ))}
          </div>
        </>
      )}
    </div>
  );
}

// -- Narrow Workflows Tab -----------------------------------------------------
function NarrowTab({ scanId }) {
  const [scope, setScope] = useState('');
  const [validation, setValidation] = useState(null);
  const [creating, setCreating] = useState(false);
  const [workflow, setWorkflow] = useState(null);
  const [status, setStatus] = useState(null);
  const handleValidate = async () => {
    try {
      let parsed;
      try {
        parsed = JSON.parse(scope);
      } catch {
        setValidation({ valid: false, errors: [{ field: 'scope', message: 'Invalid JSON.' }] });
        return;
      }
      const res = await api.post('/pah/narrow-workflow/validate', { scope: parsed });
      setValidation(res);
    } catch (e) {
      setValidation({ valid: false, errors: [{ field: 'api', message: e.message }] });
    }
  };
  const handleCreate = async () => {
    setCreating(true);
    try {
      const res = await api.post('/pah/narrow-workflow/create', { scanId, scope: JSON.parse(scope) });
      setWorkflow(res);
      setStatus('Created narrow workflow');
    } catch (e) {
      setStatus('Error: ' + e.message);
    }
    setCreating(false);
  };
  const handleCleanup = async () => {
    try {
      const res = await api.post('/pah/narrow-workflow/' + scanId + '/cleanup');
      setStatus('Cleanup: ' + (res.cleaned ? 'Workspace cleaned' : 'Nothing to clean'));
    } catch (e) {
      setStatus('Cleanup error: ' + e.message);
    }
  };
  return (
    <div>
      <div style={{ marginBottom: 12 }}>
        <span className="mono" style={{ fontSize: 14, fontWeight: 600 }}>
          Narrow Private Workflows
        </span>
        <span className="mono" style={{ marginLeft: 8, fontSize: 11, color: 'var(--text-3)' }}>
          Scope-restricted audit engine � limit by files, contracts, functions, or vulnerability classes.
        </span>
      </div>
      <div style={{ marginBottom: 12 }}>
        <label className="mono" style={{ fontSize: 11, color: 'var(--text-2)', display: 'block', marginBottom: 4 }}>
          Scope JSON
        </label>
        <textarea
          rows={8}
          value={scope}
          onChange={(e) => setScope(e.target.value)}
          placeholder={'e.g. {"files": ["src/*.sol"], "contracts": ["Vault"], "vulnClasses": ["reentrancy"]}'}
          style={{
            width: '100%',
            padding: 8,
            fontSize: 12,
            fontFamily: 'monospace',
            borderRadius: 6,
            border: '1px solid var(--border)',
            background: 'var(--surface)',
          }}
        />
      </div>
      <div style={{ display: 'flex', gap: 8, marginBottom: 12 }}>
        <Button variant="subtle" onClick={handleValidate}>
          Validate Scope
        </Button>
        <Button variant="primary" onClick={handleCreate} disabled={creating}>
          Create Workflow
        </Button>
        <Button variant="ghost" onClick={handleCleanup}>
          Cleanup Workspace
        </Button>
      </div>
      {validation && (
        <div
          style={{
            padding: 10,
            borderRadius: 8,
            background: validation.valid ? 'var(--run-bg)' : 'var(--err-bg)',
            marginBottom: 12,
          }}
        >
          <span className="mono" style={{ fontSize: 12, color: validation.valid ? 'var(--run)' : 'var(--err)' }}>
            {validation.valid
              ? 'Valid scope'
              : 'Invalid: ' + (validation.errors || []).map((e) => e.message).join('; ')}
          </span>
        </div>
      )}
      {workflow && (
        <div style={{ padding: 12, borderRadius: 8, border: '1px solid var(--border)', marginBottom: 12 }}>
          <div className="mono" style={{ fontSize: 12, fontWeight: 600, marginBottom: 4 }}>
            Workflow: {workflow.name}
          </div>
          <pre style={{ fontSize: 11, color: 'var(--text-2)', whiteSpace: 'pre-wrap', margin: 0 }}>
            {JSON.stringify(workflow.config, null, 2)}
          </pre>
        </div>
      )}
      {status && (
        <div className="mono" style={{ fontSize: 11, color: 'var(--text-2)' }}>
          {status}
        </div>
      )}
    </div>
  );
}

// -- Benchmark Tab ------------------------------------------------------------
function BenchmarkTab() {
  const [leaderboard, setLeaderboard] = useState(null);
  const [trends, setTrends] = useState(null);
  const [trendSlug, setTrendSlug] = useState('');
  const [loading, setLoading] = useState(false);
  const loadLeaderboard = async () => {
    setLoading(true);
    try {
      const res = await api.get('/pah/benchmarks/leaderboard');
      setLeaderboard(res);
    } catch (e) {
      setLeaderboard({ error: e.message });
    }
    setLoading(false);
  };
  const loadTrends = async () => {
    if (!trendSlug) return;
    setLoading(true);
    try {
      const res = await api.get('/pah/benchmarks/trends/' + trendSlug);
      setTrends(res);
    } catch (e) {
      setTrends({ error: e.message });
    }
    setLoading(false);
  };
  return (
    <div>
      <div style={{ marginBottom: 12 }}>
        <span className="mono" style={{ fontSize: 14, fontWeight: 600 }}>
          Private Benchmark Suite
        </span>
        <span className="mono" style={{ marginLeft: 8, fontSize: 11, color: 'var(--text-3)' }}>
          EVMbench-inspired grading with precision/recall/F1, state progression scores, and improvement trends.
        </span>
      </div>
      <div style={{ display: 'flex', gap: 8, marginBottom: 12 }}>
        <Button variant="primary" onClick={loadLeaderboard}>
          Load Leaderboard
        </Button>
      </div>
      <div style={{ display: 'flex', gap: 8, marginBottom: 12, alignItems: 'center' }}>
        <input
          value={trendSlug}
          onChange={(e) => setTrendSlug(e.target.value)}
          placeholder="Benchmark slug"
          style={{
            padding: '6px 10px',
            fontSize: 12,
            borderRadius: 6,
            border: '1px solid var(--border)',
            background: 'var(--surface)',
            width: 200,
          }}
        />
        <Button variant="subtle" onClick={loadTrends}>
          Load Trends
        </Button>
      </div>
      {loading && <Spinner />}
      {leaderboard && !leaderboard.error && (
        <div style={{ marginBottom: 12 }}>
          <div className="mono" style={{ fontSize: 12, fontWeight: 600, marginBottom: 8 }}>
            Leaderboard
          </div>
          <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 12 }}>
            <thead>
              <tr style={{ borderBottom: '1px solid var(--border)' }}>
                <th style={{ textAlign: 'left', padding: '6px 8px' }}>Case</th>
                <th style={{ textAlign: 'right', padding: '6px 8px' }}>F1</th>
                <th style={{ textAlign: 'right', padding: '6px 8px' }}>Precision</th>
                <th style={{ textAlign: 'right', padding: '6px 8px' }}>Recall</th>
                <th style={{ textAlign: 'right', padding: '6px 8px' }}>State Score</th>
                <th style={{ textAlign: 'right', padding: '6px 8px' }}>Runs</th>
              </tr>
            </thead>
            <tbody>
              {(leaderboard.entries || []).map((e, i) => (
                <tr key={i} style={{ borderBottom: '1px solid var(--border)' }}>
                  <td style={{ padding: '6px 8px' }}>{e.slug}</td>
                  <td style={{ textAlign: 'right', padding: '6px 8px' }}>
                    {e.avgF1 != null ? e.avgF1.toFixed(3) : '-'}
                  </td>
                  <td style={{ textAlign: 'right', padding: '6px 8px' }}>
                    {e.avgPrecision != null ? e.avgPrecision.toFixed(3) : '-'}
                  </td>
                  <td style={{ textAlign: 'right', padding: '6px 8px' }}>
                    {e.avgRecall != null ? e.avgRecall.toFixed(3) : '-'}
                  </td>
                  <td style={{ textAlign: 'right', padding: '6px 8px' }}>
                    {e.avgStateScore != null ? e.avgStateScore.toFixed(1) : '-'}
                  </td>
                  <td style={{ textAlign: 'right', padding: '6px 8px' }}>{e.runCount || 0}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {trends && !trends.error && (
        <div>
          <div className="mono" style={{ fontSize: 12, fontWeight: 600, marginBottom: 8 }}>
            Trends: {trendSlug}
          </div>
          {trends.runs && trends.runs.length > 0 ? (
            <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 12 }}>
              <thead>
                <tr style={{ borderBottom: '1px solid var(--border)' }}>
                  <th style={{ textAlign: 'left', padding: '6px 8px' }}>Run</th>
                  <th style={{ textAlign: 'right', padding: '6px 8px' }}>F1</th>
                  <th style={{ textAlign: 'right', padding: '6px 8px' }}>Precision</th>
                  <th style={{ textAlign: 'right', padding: '6px 8px' }}>Recall</th>
                  <th style={{ textAlign: 'right', padding: '6px 8px' }}>State Score</th>
                </tr>
              </thead>
              <tbody>
                {trends.runs.map((r, i) => (
                  <tr key={i} style={{ borderBottom: '1px solid var(--border)' }}>
                    <td style={{ padding: '6px 8px' }}>#{i + 1}</td>
                    <td style={{ textAlign: 'right', padding: '6px 8px' }}>
                      {r.metrics && r.metrics.f1 != null ? r.metrics.f1.toFixed(3) : '-'}
                    </td>
                    <td style={{ textAlign: 'right', padding: '6px 8px' }}>
                      {r.metrics && r.metrics.precision != null ? r.metrics.precision.toFixed(3) : '-'}
                    </td>
                    <td style={{ textAlign: 'right', padding: '6px 8px' }}>
                      {r.metrics && r.metrics.recall != null ? r.metrics.recall.toFixed(3) : '-'}
                    </td>
                    <td style={{ textAlign: 'right', padding: '6px 8px' }}>
                      {r.metrics && r.metrics.stateProgressionScore != null
                        ? r.metrics.stateProgressionScore.toFixed(1)
                        : '-'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <div className="mono" style={{ fontSize: 11, color: 'var(--text-3)' }}>
              No runs yet
            </div>
          )}
        </div>
      )}
    </div>
  );
}

// -- Self-Improvement Tab -----------------------------------------------------
function ImproveTab({ scanId }) {
  const [analysis, setAnalysis] = useState(null);
  const [maturity, setMaturity] = useState(null);
  const [history, setHistory] = useState(null);
  const [loading, setLoading] = useState(false);
  const analyze = async () => {
    setLoading(true);
    try {
      const res = await api.post('/pah/improve/' + scanId + '/analyze');
      setAnalysis(res);
    } catch (e) {
      setAnalysis({ error: e.message });
    }
    setLoading(false);
  };
  const loadMaturity = async () => {
    setLoading(true);
    try {
      const res = await api.get('/pah/improve/maturity');
      setMaturity(res);
    } catch (e) {
      setMaturity({ error: e.message });
    }
    setLoading(false);
  };
  const loadHistory = async () => {
    setLoading(true);
    try {
      const res = await api.get('/pah/improve/' + scanId + '/history');
      setHistory(res);
    } catch (e) {
      setHistory({ error: e.message });
    }
    setLoading(false);
  };
  return (
    <div>
      <div style={{ marginBottom: 12 }}>
        <span className="mono" style={{ fontSize: 14, fontWeight: 600 }}>
          Self-Improvement Loop
        </span>
        <span className="mono" style={{ marginLeft: 8, fontSize: 11, color: 'var(--text-3)' }}>
          Post-scan error pattern analysis, bottleneck detection, and PAH maturity assessment (5 dimensions x 5 levels).
        </span>
      </div>
      <div style={{ display: 'flex', gap: 8, marginBottom: 12 }}>
        <Button variant="primary" onClick={analyze}>
          Analyze Scan
        </Button>
        <Button variant="subtle" onClick={loadMaturity}>
          Assess Maturity
        </Button>
        <Button variant="ghost" onClick={loadHistory}>
          History
        </Button>
      </div>
      {loading && <Spinner />}
      {analysis && !analysis.error && (
        <div style={{ marginBottom: 12 }}>
          <div className="mono" style={{ fontSize: 12, fontWeight: 600, marginBottom: 8 }}>
            Analysis
          </div>
          {analysis.errorPatterns && analysis.errorPatterns.length > 0 && (
            <div style={{ marginBottom: 8 }}>
              <span className="mono" style={{ fontSize: 11, color: 'var(--text-2)' }}>
                Error Patterns
              </span>
              <ul style={{ margin: '4px 0', fontSize: 11 }}>
                {analysis.errorPatterns.map((p, i) => (
                  <li key={i}>
                    {p.pattern} ({p.count}x)
                  </li>
                ))}
              </ul>
            </div>
          )}
          {analysis.bottlenecks && analysis.bottlenecks.length > 0 && (
            <div>
              <span className="mono" style={{ fontSize: 11, color: 'var(--text-2)' }}>
                Bottlenecks
              </span>
              <ul style={{ margin: '4px 0', fontSize: 11 }}>
                {analysis.bottlenecks.map((b, i) => (
                  <li key={i}>
                    {b.description} ({b.severity})
                  </li>
                ))}
              </ul>
            </div>
          )}
          {analysis.grepPatterns && (
            <div style={{ marginTop: 8 }}>
              <span className="mono" style={{ fontSize: 11, color: 'var(--text-2)' }}>
                Suggested Grep Patterns
              </span>
              <pre
                style={{
                  margin: '4px 0',
                  fontSize: 11,
                  whiteSpace: 'pre-wrap',
                  background: 'var(--surface)',
                  padding: 8,
                  borderRadius: 6,
                }}
              >
                {analysis.grepPatterns.join('\n')}
              </pre>
            </div>
          )}
        </div>
      )}
      {maturity && !maturity.error && (
        <div style={{ marginBottom: 12 }}>
          <div className="mono" style={{ fontSize: 12, fontWeight: 600, marginBottom: 8 }}>
            PAH Maturity: {maturity.overallLevel}/5
          </div>
          <div style={{ display: 'grid', gap: 8 }}>
            {(maturity.dimensions || []).map((d, i) => (
              <div key={i} style={{ padding: 10, borderRadius: 8, border: '1px solid var(--border)' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <span className="mono" style={{ fontSize: 12 }}>
                    {d.name}
                  </span>
                  <span
                    className="mono"
                    style={{
                      fontSize: 12,
                      color: d.level >= 4 ? 'var(--run)' : d.level >= 3 ? '#f59e0b' : 'var(--text-3)',
                    }}
                  >
                    Level {d.level}/5 � {d.status}
                  </span>
                </div>
                <div style={{ fontSize: 11, color: 'var(--text-2)', marginTop: 4 }}>{d.reasoning}</div>
              </div>
            ))}
          </div>
        </div>
      )}
      {history && !history.error && (
        <div>
          <div className="mono" style={{ fontSize: 12, fontWeight: 600, marginBottom: 8 }}>
            Improvement History
          </div>
          {history.entries && history.entries.length > 0 ? (
            <div style={{ display: 'grid', gap: 6 }}>
              {history.entries.map((e, i) => (
                <div key={i} style={{ padding: 8, borderRadius: 6, border: '1px solid var(--border)', fontSize: 11 }}>
                  <span style={{ color: 'var(--text-2)' }}>{new Date(e.timestamp).toLocaleString()}</span>
                  <span style={{ marginLeft: 8 }}>
                    {e.type}: {e.description}
                  </span>
                </div>
              ))}
            </div>
          ) : (
            <div className="mono" style={{ fontSize: 11, color: 'var(--text-3)' }}>
              No improvement history yet
            </div>
          )}
        </div>
      )}
    </div>
  );
}

// -- Trusted Artifacts Tab ----------------------------------------------------
function ArtifactsTab({ scanId }) {
  const [kind, setKind] = useState('step_result');
  const [producer, setProducer] = useState('');
  const [command, setCommand] = useState('');
  const [result, setResult] = useState(null);
  const [verifyId, setVerifyId] = useState('');
  const [verifyResult, setVerifyResult] = useState(null);
  const [custodyId, setCustodyId] = useState('');
  const [custodyResult, setCustodyResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const createArtifact = async () => {
    setLoading(true);
    try {
      const res = await api.post('/pah/artifacts/trusted', {
        scanId,
        kind,
        producer,
        command: command.split('\n').filter(Boolean),
        exitCode: 0,
        stdout: '',
        stderr: '',
      });
      setResult(res);
    } catch (e) {
      setResult({ error: e.message });
    }
    setLoading(false);
  };
  const verifyArtifact = async () => {
    if (!verifyId) return;
    setLoading(true);
    try {
      const res = await api.post('/pah/artifacts/' + verifyId + '/verify');
      setVerifyResult(res);
    } catch (e) {
      setVerifyResult({ error: e.message });
    }
    setLoading(false);
  };
  const loadCustody = async () => {
    if (!custodyId) return;
    setLoading(true);
    try {
      const res = await api.get('/pah/artifacts/' + custodyId + '/custody');
      setCustodyResult(res);
    } catch (e) {
      setCustodyResult({ error: e.message });
    }
    setLoading(false);
  };
  return (
    <div>
      <div style={{ marginBottom: 12 }}>
        <span style={{ fontSize: 14, fontWeight: 600 }}>Trusted Runtime Artifacts</span>
        <span style={{ marginLeft: 8, fontSize: 11, color: 'var(--text-3)' }}>
          Cryptographic chain of custody � SHA256 hashes, parent linkage, signature, and integrity verification.
        </span>
      </div>
      <div style={{ marginBottom: 16 }}>
        <div className="mono" style={{ fontSize: 12, fontWeight: 600, marginBottom: 8 }}>
          Create Artifact
        </div>
        <div style={{ display: 'grid', gap: 8, maxWidth: 500 }}>
          <input
            value={kind}
            onChange={(e) => setKind(e.target.value)}
            placeholder="Kind (step_result, exploit_poc, production_path)"
            style={{
              padding: '6px 10px',
              fontSize: 12,
              borderRadius: 6,
              border: '1px solid var(--border)',
              background: 'var(--surface)',
            }}
          />
          <input
            value={producer}
            onChange={(e) => setProducer(e.target.value)}
            placeholder="Producer (e.g. forge, slither)"
            style={{
              padding: '6px 10px',
              fontSize: 12,
              borderRadius: 6,
              border: '1px solid var(--border)',
              background: 'var(--surface)',
            }}
          />
          <textarea
            value={command}
            onChange={(e) => setCommand(e.target.value)}
            placeholder="Command (one per line)"
            rows={3}
            style={{
              padding: 8,
              fontSize: 12,
              fontFamily: 'monospace',
              borderRadius: 6,
              border: '1px solid var(--border)',
              background: 'var(--surface)',
            }}
          />
          <Button variant="primary" onClick={createArtifact} disabled={loading} style={{ width: 140 }}>
            Create Artifact
          </Button>
        </div>
        {result && (
          <div
            style={{
              marginTop: 8,
              padding: 10,
              borderRadius: 6,
              background: result.error ? 'var(--err-bg)' : 'var(--run-bg)',
            }}
          >
            <span className="mono" style={{ fontSize: 11, color: result.error ? 'var(--err)' : 'var(--run)' }}>
              {result.error ||
                'Created: ' + result.id + ' (hash: ' + (result.chainHash ? result.chainHash.slice(0, 16) : '') + '...)'}
            </span>
          </div>
        )}
      </div>
      <div style={{ marginBottom: 16 }}>
        <div className="mono" style={{ fontSize: 12, fontWeight: 600, marginBottom: 8 }}>
          Verify Integrity
        </div>
        <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
          <input
            value={verifyId}
            onChange={(e) => setVerifyId(e.target.value)}
            placeholder="Artifact ID"
            style={{
              padding: '6px 10px',
              fontSize: 12,
              borderRadius: 6,
              border: '1px solid var(--border)',
              background: 'var(--surface)',
              width: 200,
            }}
          />
          <Button variant="subtle" onClick={verifyArtifact} disabled={loading}>
            Verify
          </Button>
        </div>
        {verifyResult && (
          <div style={{ marginTop: 8, padding: 10, borderRadius: 6, border: '1px solid var(--border)' }}>
            <span className="mono" style={{ fontSize: 11, color: verifyResult.valid ? 'var(--run)' : 'var(--err)' }}>
              {verifyResult.valid ? 'Integrity verified' : 'Integrity check failed'}
            </span>
            {verifyResult.details && (
              <pre style={{ margin: '4px 0 0', fontSize: 10, color: 'var(--text-2)', whiteSpace: 'pre-wrap' }}>
                {JSON.stringify(verifyResult.details, null, 2)}
              </pre>
            )}
          </div>
        )}
      </div>
      <div>
        <div className="mono" style={{ fontSize: 12, fontWeight: 600, marginBottom: 8 }}>
          Chain of Custody
        </div>
        <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
          <input
            value={custodyId}
            onChange={(e) => setCustodyId(e.target.value)}
            placeholder="Artifact ID"
            style={{
              padding: '6px 10px',
              fontSize: 12,
              borderRadius: 6,
              border: '1px solid var(--border)',
              background: 'var(--surface)',
              width: 200,
            }}
          />
          <Button variant="subtle" onClick={loadCustody} disabled={loading}>
            Walk Chain
          </Button>
        </div>
        {custodyResult && (
          <div style={{ marginTop: 8 }}>
            {(custodyResult.chain || []).map((node, i) => (
              <div
                key={i}
                style={{
                  padding: 8,
                  marginBottom: 4,
                  borderRadius: 6,
                  border: '1px solid var(--border)',
                  fontSize: 11,
                }}
              >
                <div>
                  Step {i}: {node.kind} (id: {node.id})
                </div>
                <div className="mono" style={{ color: 'var(--text-3)', fontSize: 10 }}>
                  Hash: {(node.chainHash || '').slice(0, 20)}...
                </div>
                <div className="mono" style={{ color: 'var(--text-3)', fontSize: 10 }}>
                  Producer: {node.producer || 'unknown'}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}

// -- Production-Fork Enforcement Tab ------------------------------------------
function ForkTab() {
  const [vulnId, setVulnId] = useState('');
  const [validationResult, setValidationResult] = useState(null);
  const [checks, setChecks] = useState(null);
  const [loading, setLoading] = useState(false);
  const validate = async () => {
    if (!vulnId) return;
    setLoading(true);
    try {
      const res = await api.post('/pah/production-fork/validate/' + vulnId);
      setValidationResult(res);
    } catch (e) {
      setValidationResult({ error: e.message });
    }
    setLoading(false);
  };
  const checkProtections = async () => {
    setLoading(true);
    try {
      const res = await api.post('/pah/production-fork/check-protections', { jsonAnswer: {} });
      setChecks(res);
    } catch (e) {
      setChecks({ error: e.message });
    }
    setLoading(false);
  };
  return (
    <div>
      <div style={{ marginBottom: 12 }}>
        <span style={{ fontSize: 14, fontWeight: 600 }}>Production-Fork Enforcement</span>
        <span style={{ marginLeft: 8, fontSize: 11, color: 'var(--text-3)' }}>
          Cheat-code-free exploit validation � 16 forbidden forge patterns, precondition reachability, execution plans.
        </span>
      </div>
      <div style={{ display: 'flex', gap: 8, alignItems: 'center', marginBottom: 12 }}>
        <input
          value={vulnId}
          onChange={(e) => setVulnId(e.target.value)}
          placeholder="Vulnerability ID"
          style={{
            padding: '6px 10px',
            fontSize: 12,
            borderRadius: 6,
            border: '1px solid var(--border)',
            background: 'var(--surface)',
            width: 200,
          }}
        />
        <Button variant="primary" onClick={validate} disabled={loading}>
          Validate
        </Button>
        <Button variant="subtle" onClick={checkProtections}>
          Check Protections
        </Button>
      </div>
      {validationResult && !validationResult.error && (
        <div style={{ marginBottom: 12 }}>
          <div
            style={{
              padding: 10,
              borderRadius: 6,
              background: validationResult.valid ? 'var(--run-bg)' : 'var(--err-bg)',
              marginBottom: 8,
            }}
          >
            <span
              className="mono"
              style={{ fontSize: 12, color: validationResult.valid ? 'var(--run)' : 'var(--err)' }}
            >
              {validationResult.valid ? 'Passes all production-fork checks' : 'Validation issues found'}
            </span>
          </div>
          {validationResult.issues && validationResult.issues.length > 0 && (
            <div style={{ display: 'grid', gap: 4 }}>
              {validationResult.issues.map((issue, i) => (
                <div key={i} style={{ padding: 8, borderRadius: 6, background: 'var(--surface-2)', fontSize: 11 }}>
                  <span style={{ color: 'var(--err)' }}>{issue.area}</span>: {issue.error}
                </div>
              ))}
            </div>
          )}
          {validationResult.executionPlan && (
            <div style={{ marginTop: 8, padding: 10, borderRadius: 6, border: '1px solid var(--border)' }}>
              <div className="mono" style={{ fontSize: 11, fontWeight: 600, marginBottom: 4 }}>
                Execution Plan
              </div>
              <pre style={{ fontSize: 10, color: 'var(--text-2)', whiteSpace: 'pre-wrap', margin: 0 }}>
                {JSON.stringify(validationResult.executionPlan, null, 2)}
              </pre>
            </div>
          )}
        </div>
      )}
      {checks && (
        <div style={{ padding: 10, borderRadius: 6, border: '1px solid var(--border)' }}>
          <div className="mono" style={{ fontSize: 11, fontWeight: 600, marginBottom: 4 }}>
            Protection Analysis
          </div>
          <div className="mono" style={{ fontSize: 11, color: checks.blocked ? 'var(--err)' : 'var(--run)' }}>
            {checks.blocked
              ? 'Protected by: ' + (checks.protections || []).join(', ')
              : 'No protection patterns detected'}
          </div>
          {checks.note && <div style={{ fontSize: 10, color: 'var(--text-3)', marginTop: 4 }}>{checks.note}</div>}
        </div>
      )}
    </div>
  );
}

// -- Cross-Scan Learning Tab --------------------------------------------------
function LearningTab({ scanId }) {
  const [summary, setSummary] = useState(null);
  const [query, setQuery] = useState('');
  const [retrieved, setRetrieved] = useState(null);
  const [recommendations, setRecommendations] = useState(null);
  const [loading, setLoading] = useState(false);
  const loadSummary = async () => {
    setLoading(true);
    try {
      const res = await api.get('/pah/learning/summary');
      setSummary(res);
    } catch (e) {
      setSummary({ error: e.message });
    }
    setLoading(false);
  };
  const retrieve = async () => {
    if (!query) return;
    setLoading(true);
    try {
      const res = await api.post('/pah/learning/retrieve', { query });
      setRetrieved(res);
    } catch (e) {
      setRetrieved({ error: e.message });
    }
    setLoading(false);
  };
  const loadRecommendations = async () => {
    setLoading(true);
    try {
      const res = await api.get('/pah/learning/recommendations');
      setRecommendations(res);
    } catch (e) {
      setRecommendations({ error: e.message });
    }
    setLoading(false);
  };
  const indexFindings = async () => {
    setLoading(true);
    try {
      const res = await api.post('/pah/learning/index/' + scanId);
      setSummary(function (prev) {
        return { ...prev, indexed: res.indexed, indexStatus: 'done' };
      });
    } catch (e) {
      setSummary({ error: e.message });
    }
    setLoading(false);
  };
  return (
    <div>
      <div style={{ marginBottom: 12 }}>
        <span style={{ fontSize: 14, fontWeight: 600 }}>Cross-Scan Learning</span>
        <span style={{ marginLeft: 8, fontSize: 11, color: 'var(--text-3)' }}>
          RAG knowledge base � index findings, retrieve similar cases, get scan recommendations from past audits.
        </span>
      </div>
      <div style={{ display: 'flex', gap: 8, marginBottom: 12 }}>
        <Button variant="primary" onClick={loadSummary}>
          Learning Summary
        </Button>
        <Button variant="subtle" onClick={indexFindings}>
          Index Scan Findings
        </Button>
        <Button variant="ghost" onClick={loadRecommendations}>
          Recommendations
        </Button>
      </div>
      {loading && <Spinner />}
      {summary && !summary.error && (
        <div style={{ marginBottom: 12, padding: 12, borderRadius: 8, border: '1px solid var(--border)' }}>
          <div className="mono" style={{ fontSize: 12, fontWeight: 600, marginBottom: 8 }}>
            Knowledge Base Summary
          </div>
          <div className="mono" style={{ fontSize: 11, color: 'var(--text-2)' }}>
            Total scans: {summary.totalScans} | Findings indexed: {summary.totalFindingsIndexed} | Unique classes:{' '}
            {summary.uniqueClasses}
          </div>
          {summary.indexed !== undefined && (
            <div className="mono" style={{ fontSize: 11, color: 'var(--run)', marginTop: 4 }}>
              Indexed {summary.indexed} findings for this scan
            </div>
          )}
          {summary.topClasses && summary.topClasses.length > 0 && (
            <div style={{ marginTop: 8 }}>
              <span className="mono" style={{ fontSize: 10, color: 'var(--text-3)', textTransform: 'uppercase' }}>
                Top Vulnerability Classes
              </span>
              <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginTop: 4 }}>
                {summary.topClasses.map((c, i) => (
                  <span
                    key={i}
                    style={{ padding: '3px 8px', borderRadius: 4, background: 'var(--surface-2)', fontSize: 11 }}
                  >
                    {c.class}: {c.count}
                  </span>
                ))}
              </div>
            </div>
          )}
          {summary.stateDistribution && (
            <div style={{ marginTop: 8 }}>
              <span className="mono" style={{ fontSize: 10, color: 'var(--text-3)', textTransform: 'uppercase' }}>
                State Distribution
              </span>
              <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginTop: 4 }}>
                {Object.entries(summary.stateDistribution).map(([state, count]) => (
                  <span
                    key={state}
                    style={{ padding: '3px 8px', borderRadius: 4, background: 'var(--surface-2)', fontSize: 11 }}
                  >
                    {state}: {count}
                  </span>
                ))}
              </div>
            </div>
          )}
        </div>
      )}
      <div style={{ marginBottom: 12 }}>
        <div className="mono" style={{ fontSize: 12, fontWeight: 600, marginBottom: 8 }}>
          Retrieve Similar Findings
        </div>
        <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Describe the vulnerability pattern..."
            style={{
              padding: '6px 10px',
              fontSize: 12,
              borderRadius: 6,
              border: '1px solid var(--border)',
              background: 'var(--surface)',
              flex: 1,
            }}
          />
          <Button variant="primary" onClick={retrieve} disabled={loading}>
            Search
          </Button>
        </div>
        {retrieved && retrieved.length > 0 && (
          <div style={{ marginTop: 8, display: 'grid', gap: 6 }}>
            {retrieved.map((entry, i) => (
              <div key={i} style={{ padding: 8, borderRadius: 6, border: '1px solid var(--border)', fontSize: 11 }}>
                <div style={{ fontWeight: 600 }}>{entry.title}</div>
                <div className="mono" style={{ color: 'var(--text-2)', marginTop: 2 }}>
                  {entry.vulnerabilityClass} | {entry.severity} | similarity:{' '}
                  {entry.similarity != null ? entry.similarity.toFixed(2) : 'N/A'}
                </div>
                <div style={{ color: 'var(--text-3)', marginTop: 2 }}>
                  {entry.description ? entry.description.slice(0, 200) : ''}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
      {recommendations && recommendations.length > 0 && (
        <div style={{ marginBottom: 12 }}>
          <div className="mono" style={{ fontSize: 12, fontWeight: 600, marginBottom: 8 }}>
            Scan Recommendations
          </div>
          <div style={{ display: 'grid', gap: 6 }}>
            {recommendations.map((rec, i) => (
              <div key={i} style={{ padding: 10, borderRadius: 6, border: '1px solid var(--border)', fontSize: 11 }}>
                <span style={{ fontWeight: 600, textTransform: 'capitalize' }}>{rec.type.replace(/_/g, ' ')}</span>
                <div style={{ color: 'var(--text-2)', marginTop: 2 }}>{rec.note}</div>
                {rec.topClasses && (
                  <div style={{ display: 'flex', gap: 4, marginTop: 4 }}>
                    {rec.topClasses.map((c, j) => (
                      <span
                        key={j}
                        style={{ padding: '2px 6px', borderRadius: 3, background: 'var(--surface-2)', fontSize: 10 }}
                      >
                        {c.class}: {c.count}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
