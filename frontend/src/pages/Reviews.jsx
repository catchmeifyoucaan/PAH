import { useId, useState } from 'react';
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom';
import { api, apiErrorMessages } from '../api/client.js';
import { usePageChrome } from '../context/ui.jsx';
import { Button, ErrorState, Spinner } from '../components/ui.jsx';
import { useFetch } from '../lib/useFetch.js';
import './Reviews.css';

const PROFILES = { repository: 'Repository Review', web: 'Application Evidence Review', fix: 'Review a Fix' };
const STAGES = ['intake', 'inventory', 'review', 'evidence', 'report'];
const LABELS = {
  api_spec: 'OpenAPI / Swagger JSON',
  configuration: 'Configuration JSON',
  report: 'Existing report',
  patch: 'Unified diff',
  ci: 'CI record JSON',
};
const STATUS = {
  queued: 'Queued',
  running: 'In progress',
  paused: 'Paused',
  needs_input: 'Needs input',
  completed: 'Complete',
  failed: 'Failed',
  cancelled: 'Cancelled',
};
const ACTIVE = ['queued', 'running'];
const RESUMABLE = ['paused', 'needs_input'];
const TERMINAL = ['completed', 'failed', 'cancelled'];

function targetLabel({ target }) {
  return target.repository || target.url || target.title;
}

function PageHeader({ title, children }) {
  return (
    <header className="reviews-header">
      <h1>{title}</h1>
      {children}
    </header>
  );
}

function InlineError({ error }) {
  return error ? (
    <p role="alert" className="reviews-error">
      {apiErrorMessages(error, { includeField: false }).join(' ')}
    </p>
  ) : null;
}

export function Reviews() {
  const { data, loading, error, reload } = useFetch(() => api.reviews(), [], { pollMs: 2500 });
  usePageChrome([{ label: 'Evidence Reviews', active: true }], null, []);
  return (
    <main className="reviews-page">
      <PageHeader title="Evidence Reviews">
        <Button to="/reviews/new">New review</Button>
      </PageHeader>
      {loading ? (
        <Spinner />
      ) : error ? (
        <ErrorState error={error} onRetry={reload} />
      ) : data?.length ? (
        <ul className="reviews-list">
          {data.map((job) => (
            <li key={job.id}>
              <Link to={`/reviews/${job.id}`}>
                <span>
                  <strong>{targetLabel(job)}</strong>
                  <small>{job.profile}</small>
                </span>
                <span className="reviews-status" data-status={job.status}>
                  {STATUS[job.status]}
                </span>
              </Link>
            </li>
          ))}
        </ul>
      ) : (
        <p className="reviews-muted">Start with a repository, web asset, or proposed fix.</p>
      )}
    </main>
  );
}

function SelectField({ label, value, onChange, children }) {
  const id = useId();
  return (
    <label>
      <span id={id}>{label}</span>
      <select aria-labelledby={id} value={value} onChange={(event) => onChange(event.target.value)}>
        {children}
      </select>
    </label>
  );
}

function InputField({ label, onChange, ...props }) {
  return (
    <label>
      {label}
      <input {...props} onChange={(event) => onChange(event.target.value)} />
    </label>
  );
}

const initial = {
  kind: 'repository',
  source: 'local',
  repository: '',
  ref: '',
  include: '',
  exclude: '',
  url: '',
  title: '',
  revision: '',
  modelProvider: 'local',
  model: '',
  budgetSeconds: '300',
  budgetTokens: '16000',
};

export function CreateReview() {
  const navigate = useNavigate();
  const [search] = useSearchParams();
  const findingId = search.get('findingId');
  const fromWebIntake = search.get('target') === 'web';
  const { data: options, error: optionsError } = useFetch(() => api.reviewOptions(), []);
  const [form, setForm] = useState(() => ({
    ...initial,
    kind: findingId ? 'fix' : fromWebIntake ? 'web' : 'repository',
  }));
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const set = (field) => (value) => setForm((previous) => ({ ...previous, [field]: value }));
  const splitPaths = (value) =>
    value
      .split('\n')
      .map((part) => part.trim())
      .filter(Boolean);
  usePageChrome(
    [
      { label: 'Evidence Reviews', to: '/reviews' },
      { label: 'New review', active: true },
    ],
    null,
    []
  );

  async function submit(event) {
    event.preventDefault();
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      const target =
        form.kind === 'repository'
          ? {
              source: form.source,
              repository: form.repository,
              ref: form.ref,
              include: splitPaths(form.include),
              exclude: splitPaths(form.exclude),
            }
          : form.kind === 'web'
            ? { url: form.url }
            : { title: form.title, findingId, revision: form.revision };
      const job = await api.createReview({
        ...target,
        kind: form.kind,
        modelProvider: form.modelProvider,
        model: form.model,
        budgetSeconds: Number(form.budgetSeconds),
        budgetTokens: Number(form.budgetTokens),
      });
      navigate(`/reviews/${job.id}`);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="reviews-page">
      <PageHeader title={fromWebIntake && form.kind === 'web' ? 'Web or API target' : 'New review'} />
      <form className="reviews-panel reviews-form" onSubmit={submit}>
        <SelectField label="Target" value={form.kind} onChange={set('kind')}>
          <option value="repository">Repository</option>
          <option value="web">Web asset</option>
          <option value="fix">Proposed fix</option>
        </SelectField>
        {form.kind === 'repository' && (
          <>
            <SelectField
              label="Repository source"
              value={form.source}
              onChange={(value) => setForm((previous) => ({ ...previous, source: value, repository: '' }))}
            >
              <option value="local">Local Git checkout</option>
              <option value="github">GitHub</option>
            </SelectField>
            {form.source === 'local' ? (
              <SelectField label="Local repository" value={form.repository} onChange={set('repository')}>
                <option value="">Select a repository</option>
                {(options?.localRepositories ?? []).map((repo) => (
                  <option key={repo}>{repo}</option>
                ))}
              </SelectField>
            ) : (
              <InputField
                label="GitHub repository"
                required
                placeholder="owner/repository"
                value={form.repository}
                onChange={set('repository')}
              />
            )}
            <InputField label="Branch, tag, or commit" placeholder="HEAD" value={form.ref} onChange={set('ref')} />
            <details>
              <summary>Limit repository paths</summary>
              <label>
                Include paths (one per line)
                <textarea value={form.include} onChange={(event) => set('include')(event.target.value)} />
              </label>
              <label>
                Exclude paths (one per line)
                <textarea value={form.exclude} onChange={(event) => set('exclude')(event.target.value)} />
              </label>
            </details>
          </>
        )}
        {form.kind === 'web' && (
          <>
            <InputField label="Application or API URL" type="url" required value={form.url} onChange={set('url')} />
            <p className="reviews-muted">
              Add an API specification, configuration, or existing report after creating the review.
            </p>
          </>
        )}
        {form.kind === 'fix' && (
          <>
            {findingId ? (
              <p>Linked to finding #{findingId}.</p>
            ) : (
              <InputField label="Issue title" required value={form.title} onChange={set('title')} />
            )}
            <InputField label="Proposed fix commit (optional)" value={form.revision} onChange={set('revision')} />
            <p className="reviews-muted">Attach the proposed diff and optional CI results after creating the review.</p>
          </>
        )}
        <details>
          <summary>Model and budget</summary>
          <SelectField label="Review provider" value={form.modelProvider} onChange={set('modelProvider')}>
            {(options?.providers ?? ['local']).map((provider) => (
              <option key={provider} value={provider}>
                {
                  {
                    local: 'Local evidence review',
                    codex: 'ChatGPT (Codex)',
                    openai: 'OpenAI',
                    anthropic: 'Anthropic',
                  }[provider]
                }
              </option>
            ))}
          </SelectField>
          {form.modelProvider === 'codex' ? (
            <p className="reviews-muted">GPT‑6 Luna · medium reasoning</p>
          ) : (
            form.modelProvider !== 'local' && (
              <InputField label="Model ID" required value={form.model} onChange={set('model')} />
            )
          )}
          <InputField
            label="Active time limit (seconds)"
            type="number"
            min="1"
            max="3600"
            required
            value={form.budgetSeconds}
            onChange={set('budgetSeconds')}
          />
          {form.modelProvider !== 'local' && (
            <InputField
              label="Token limit"
              type="number"
              min="0"
              max="200000"
              required
              value={form.budgetTokens}
              onChange={set('budgetTokens')}
            />
          )}
        </details>
        <InlineError error={error || optionsError} />
        <div className="reviews-actions">
          <Button type="submit" disabled={busy || (form.kind === 'repository' && !form.repository)}>
            {busy ? 'Creating…' : form.kind === 'web' ? 'Create web target' : `Start ${PROFILES[form.kind]}`}
          </Button>
        </div>
      </form>
    </main>
  );
}

function ArtifactForm({ kind, add, busy }) {
  const contentsId = useId();
  const [type, setType] = useState(kind === 'fix' ? 'patch' : kind === 'web' ? 'api_spec' : 'report');
  const [name, setName] = useState('');
  const [content, setContent] = useState('');
  const choices = kind === 'fix' ? ['patch', 'ci', 'report'] : ['api_spec', 'configuration', 'report'];
  return (
    <form
      className="reviews-panel reviews-form"
      onSubmit={async (event) => {
        event.preventDefault();
        if (!busy && (await add({ type, name, content }))) {
          setName('');
          setContent('');
        }
      }}
    >
      <h2>Add evidence</h2>
      <SelectField label="Evidence type" value={type} onChange={setType}>
        {choices.map((key) => (
          <option key={key} value={key}>
            {LABELS[key]}
          </option>
        ))}
      </SelectField>
      <InputField label="Evidence name" required maxLength={200} value={name} onChange={setName} />
      <label>
        <span id={contentsId}>Contents</span>
        <textarea
          aria-labelledby={contentsId}
          required
          value={content}
          maxLength={262144}
          rows={6}
          onChange={(event) => setContent(event.target.value)}
        />
      </label>
      {type === 'ci' && (
        <small>Supply JSON with a full commit ID in revision and a checks array with name and status.</small>
      )}
      <div className="reviews-actions">
        <Button type="submit" disabled={busy}>
          Add evidence
        </Button>
      </div>
    </form>
  );
}

export function ReviewDetail() {
  const { id } = useParams();
  const { data: job, loading, error, reload, setData } = useFetch(() => api.review(id), [id], { pollMs: 1500 });
  const [mutationError, setMutationError] = useState(null);
  const [busy, setBusy] = useState(false);
  const [budgetSeconds, setBudgetSeconds] = useState('');
  const [budgetTokens, setBudgetTokens] = useState('');
  usePageChrome(
    [
      { label: 'Evidence Reviews', to: '/reviews' },
      { label: job?.profile ?? 'Review', active: true },
    ],
    null,
    [job?.profile]
  );

  async function mutate(operation) {
    setBusy(true);
    setMutationError(null);
    try {
      setData(await operation());
      return true;
    } catch (err) {
      setMutationError(err);
      return false;
    } finally {
      setBusy(false);
    }
  }
  const act = (action, extra) => mutate(() => api.reviewAction(id, { action, ...extra }));

  if (loading && !job)
    return (
      <main className="reviews-page">
        <Spinner />
      </main>
    );
  if (error || !job)
    return (
      <main className="reviews-page">
        <ErrorState error={error} onRetry={reload} />
      </main>
    );
  const report = job.checkpoints.report ?? job.checkpoints.evidence ?? job.checkpoints.review;
  const inventory = job.checkpoints.inventory;
  const evidence = new Map((inventory?.evidence ?? []).map((item) => [item.id, item]));
  const references = (ids) => ids.map((key) => evidence.get(key)?.path ?? evidence.get(key)?.name ?? key).join(', ');
  const canResume = RESUMABLE.includes(job.status);
  return (
    <main className="reviews-page">
      <PageHeader title={targetLabel(job)}>
        <a className="reviews-text-link" href={api.reviewExportUrl(id)}>
          Export JSON
        </a>
      </PageHeader>
      <section className="reviews-panel">
        <div className="reviews-header">
          <h2>{job.profile}</h2>
          <span className="reviews-status" data-status={job.status}>
            {STATUS[job.status]}
          </span>
        </div>
        {job.model && (
          <p className="reviews-muted">
            {job.model}
            {job.reasoningEffort && ` · ${job.reasoningEffort} reasoning`}
          </p>
        )}
        <ol className="reviews-stages" aria-label="Review progress">
          {STAGES.map((stage, index) => (
            <li key={stage} data-state={job.checkpoints[stage] ? 'done' : index === job.stage ? 'current' : 'pending'}>
              {stage}
            </li>
          ))}
        </ol>
        {job.reason && <p role="status">{job.reason}</p>}
        <p className="reviews-muted">
          {(job.spentMs / 1000).toFixed(1)} / {job.budgetSeconds} active seconds · {job.spentTokens} /{' '}
          {job.budgetTokens} tokens
        </p>
        {inventory?.revision && (
          <p>
            Commit <code>{inventory.revision}</code>
          </p>
        )}
        <div className="reviews-actions">
          {ACTIVE.includes(job.status) && (
            <Button variant="ghost" disabled={busy} onClick={() => act('pause')}>
              Pause
            </Button>
          )}
          {!TERMINAL.includes(job.status) && (
            <Button variant="ghost" disabled={busy} onClick={() => act('cancel')}>
              Cancel
            </Button>
          )}
        </div>
        {canResume && (
          <form
            className="reviews-form reviews-resume"
            onSubmit={(event) => {
              event.preventDefault();
              void act('resume', {
                budgetSeconds: budgetSeconds ? Number(budgetSeconds) : undefined,
                budgetTokens: budgetTokens ? Number(budgetTokens) : undefined,
              });
            }}
          >
            <details>
              <summary>Adjust budget before resuming</summary>
              <InputField
                label="Active time limit (seconds)"
                type="number"
                min="1"
                max="3600"
                placeholder={String(job.budgetSeconds)}
                value={budgetSeconds}
                onChange={setBudgetSeconds}
              />
              <InputField
                label="Token limit"
                type="number"
                min="0"
                max="200000"
                placeholder={String(job.budgetTokens)}
                value={budgetTokens}
                onChange={setBudgetTokens}
              />
            </details>
            <div className="reviews-actions">
              <Button type="submit" disabled={busy}>
                Resume review
              </Button>
            </div>
          </form>
        )}
        <InlineError error={mutationError} />
      </section>
      {canResume && (
        <ArtifactForm
          key={job.id}
          kind={job.kind}
          busy={busy}
          add={(artifact) => mutate(() => api.addReviewArtifact(id, artifact))}
        />
      )}
      {job.artifacts.length > 0 && (
        <section className="reviews-panel">
          <h2>Supplied evidence</h2>
          <ul>
            {job.artifacts.map((item) => (
              <li key={item.id}>
                {item.name} <small>{LABELS[item.type]}</small>
              </li>
            ))}
          </ul>
        </section>
      )}
      {report && (
        <section className="reviews-panel">
          <h2>{job.status === 'completed' ? 'Review report' : 'Partial report'}</h2>
          {[
            ['Observations', report.observations],
            ['Open questions', report.questions],
          ].map(
            ([heading, items]) =>
              items?.length > 0 && (
                <div key={heading}>
                  <h3>{heading}</h3>
                  <ul>
                    {items.map((item, index) => (
                      <li key={index}>
                        {item.text}
                        {item.evidenceIds?.length > 0 && <small>{references(item.evidenceIds)}</small>}
                      </li>
                    ))}
                  </ul>
                </div>
              )
          )}
          {(report.gaps ?? inventory?.gaps)?.length > 0 && (
            <>
              <h3>Coverage gaps</h3>
              <ul>
                {(report.gaps ?? inventory.gaps).map((gap, index) => (
                  <li key={index}>{gap}</li>
                ))}
              </ul>
            </>
          )}
          {job.status === 'completed' && (
            <>
              <p role="status">
                Maintainer decision{' '}
                {job.acceptance?.decision === 'accept' ? 'accepted' : job.acceptance ? 'changes requested' : 'pending'}
              </p>
              <div className="reviews-actions">
                <Button disabled={busy} onClick={() => act('accept')}>
                  Accept review
                </Button>
                <Button variant="ghost" disabled={busy} onClick={() => act('request_changes')}>
                  Request changes
                </Button>
              </div>
            </>
          )}
        </section>
      )}
      {evidence.size > 0 && (
        <details className="reviews-panel">
          <summary>Evidence inventory ({evidence.size})</summary>
          <ul>
            {[...evidence.values()].map((item) => (
              <li key={item.id}>
                {item.path ?? item.name} <small>{item.category}</small>
              </li>
            ))}
          </ul>
        </details>
      )}
    </main>
  );
}
