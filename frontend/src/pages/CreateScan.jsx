import { useState, useEffect } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { api, ApiError } from '../api/client.js';
import { usePageChrome } from '../context/ui.jsx';
import { Spinner, ErrorState, Button } from '../components/ui.jsx';
import Markdown from '../components/Markdown.jsx';
import SearchSelect from '../components/SearchSelect.jsx';
import AuthProfilesEditor, { authProfilesPayload, validateAuthProfiles } from '../components/AuthProfilesEditor.jsx';
import ModelConfiguration, {
  modelConfigurationForCatalog,
  modelConfigurationIsValid,
} from '../components/ModelConfiguration.jsx';
import { configuredModelCatalog, configuredModelProviders, modelCatalogIsReady } from '../lib/modelProviders.js';
import { combineSeverityRanker } from '../lib/severityRanker.js';
import {
  defaultAgentSkillIdsForTarget,
  defaultPostScriptIdsForTarget,
  defaultRankerIdsForTarget,
  defaultWorkflowForTarget,
  REPOSITORY_PROFILES,
  resourcesForManualSelection,
  resourcesForTarget,
  scanTargetProfile,
  workflowsForSelection,
} from '../lib/targetResources.js';
import { scanConfigurationDraft } from '../lib/scanDuplication.js';
import { requiredScanExtraKeys } from '../lib/scanExtras.js';
import { useUnsavedChangesPrompt } from '../lib/useUnsavedChangesPrompt.js';
import { useModalDialog } from '../lib/useModalDialog.js';
import { useNewestFirst, usePagination } from '../lib/usePagination.js';
import Pagination from '../components/Pagination.jsx';
import { ResourceProvenance } from '../components/TargetProfileSelect.jsx';

const AUTO_WORKFLOW_ID = '__auto_web__';
const TARGET_WORKFLOW_RE = /^web target — (?:.+ — )?autonomous(?: v\d+)?$/i;
const isTargetWorkflowName = (name) => TARGET_WORKFLOW_RE.test(String(name || '').trim());
const CURRENT_WEB_WORKFLOW = 'Web target — autonomous v4';
const RESERVED_TARGET_HEADERS = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'set-cookie',
  'host',
  'content-length',
  'connection',
  'keep-alive',
  'proxy-connection',
  'transfer-encoding',
  'upgrade',
  'te',
  'trailer',
]);
function parseTargetRequestHeaders(input) {
  const lines = String(input || '')
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);
  const errors = [];
  const headers = [];
  const seen = new Set();
  if (lines.length > 20) errors.push('Use at most 20 headers.');
  for (const [index, line] of lines.slice(0, 20).entries()) {
    const separator = line.indexOf(':');
    const name = separator >= 0 ? line.slice(0, separator).trim() : '';
    const value = separator >= 0 ? line.slice(separator + 1).trim() : '';
    const normalized = name.toLowerCase();
    if (!/^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,128}$/.test(name)) {
      errors.push(`Line ${index + 1}: enter a valid header name followed by a colon.`);
    } else if (
      RESERVED_TARGET_HEADERS.has(normalized) ||
      normalized.startsWith('proxy-') ||
      normalized.startsWith('sec-')
    ) {
      errors.push(`Line ${index + 1}: this header is reserved.`);
    } else if (seen.has(normalized)) {
      errors.push(`Line ${index + 1}: header names must be unique.`);
    } else if (!value || value.length > 4096 || /[^\x20-\x7e]/.test(value)) {
      errors.push(`Line ${index + 1}: enter a printable value up to 4 KiB.`);
    } else {
      seen.add(normalized);
      headers.push({ name, value });
    }
  }
  if (headers.reduce((sum, header) => sum + header.name.length + header.value.length, 0) > 8192) {
    errors.push('Combined header data may not exceed 8 KiB.');
  }
  return { headers: errors.length ? [] : headers, errors };
}
const isOldManagedWebWorkflow = (workflow) =>
  workflow?.managedBy === 'open-kritt' && isTargetWorkflowName(workflow.name) && workflow.name !== CURRENT_WEB_WORKFLOW;
const AUTO_WORKFLOW_OPTION = {
  id: AUTO_WORKFLOW_ID,
  name: 'Auto — shared Web2 campaign',
  description: 'Use the shared Web2 campaign; the live engine uses the scan target and scope at runtime.',
  stepCount: 2,
  auto: true,
};

function SelectionControls({ label, selectedCount, totalCount, onSelectAll, onClearAll }) {
  return (
    <div
      role="group"
      aria-label={`${label} selection controls`}
      style={{ display: 'flex', gap: 7, margin: '-4px 0 8px' }}
    >
      <Button
        variant="ghost"
        onClick={onSelectAll}
        disabled={totalCount === 0 || selectedCount === totalCount}
        style={{ height: 28, padding: '0 10px', fontSize: 11.5 }}
      >
        Select all
      </Button>
      <Button
        variant="ghost"
        onClick={onClearAll}
        disabled={selectedCount === 0}
        style={{ height: 28, padding: '0 10px', fontSize: 11.5 }}
      >
        Clear all
      </Button>
    </div>
  );
}

const MODEL_CATALOG_RETRY_LIMIT = 25;
const MODEL_CATALOG_RETRY_DELAY_MS = 1_000;
const MAX_WEB_CONTEXT_FILE_BYTES = 512 * 1024;
const MAX_WEB_CONTEXT_TOTAL_BYTES = 800 * 1024;

const GITHUB_REPO_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+(?:\.git)?$/;

function normalizeGithubRepo(input) {
  const raw = (input ?? '').toString().trim();
  if (!raw) return '';
  if (GITHUB_REPO_RE.test(raw)) return raw.replace(/\.git$/, '');
  const ssh = /^git@github\.com:([^/]+)\/([^/#?]+?)(?:\.git)?$/.exec(raw);
  if (ssh) return `${ssh[1]}/${ssh[2]}`;
  try {
    const withProtocol = raw.startsWith('github.com/') ? `https://${raw}` : raw;
    const u = new URL(withProtocol);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return raw;
    if (u.hostname !== 'github.com') return raw;
    const segs = u.pathname.split('/').filter(Boolean);
    if (segs.length < 2) return raw;
    return `${segs[0]}/${segs[1].replace(/\.git$/, '')}`;
  } catch {
    return raw;
  }
}

function isValidRemoteRepo(input) {
  return GITHUB_REPO_RE.test(normalizeGithubRepo(input));
}

function formatRemoteRepoInput(input) {
  return isValidRemoteRepo(input) ? normalizeGithubRepo(input) : input;
}

function normalizeWebUrl(input) {
  const raw = (input ?? '').toString().trim();
  if (!raw) return '';
  try {
    const parsed = new URL(raw.includes('://') ? raw : `https://${raw}`);
    if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password) return '';
    parsed.hash = '';
    return parsed.toString();
  } catch {
    return '';
  }
}

const DOMAIN_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const IPV4_RE = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;

function normalizeDomainEntry(input) {
  let raw = (input ?? '').toString().trim().toLowerCase();
  if (!raw) return '';
  let wildcard = false;
  if (raw.startsWith('*.')) {
    wildcard = true;
    raw = raw.slice(2);
  }
  if (raw.includes('://')) {
    try {
      raw = new URL(raw).hostname;
    } catch {
      return '';
    }
  }
  raw = raw.split('/')[0].replace(/\.+$/, '');
  if (raw.includes(']')) return '';
  const port = raw.lastIndexOf(':');
  if (port !== -1 && raw.indexOf(':') === port) raw = raw.slice(0, port);
  if (!DOMAIN_RE.test(raw) && !IPV4_RE.test(raw)) return '';
  return wildcard ? `*.${raw}` : raw;
}

export function domainScopeEntries(input) {
  const domain = normalizeDomainEntry(input);
  if (!domain) return [];
  return domain.startsWith('*.') || IPV4_RE.test(domain) ? [domain] : [domain, `*.${domain}`];
}

function parseDomainList(text) {
  const entries = [];
  const invalid = [];
  const seen = new Set();
  for (const item of (text ?? '').toString().split(/[\s,;]+/)) {
    if (!item.trim()) continue;
    const domain = normalizeDomainEntry(item);
    if (!domain) invalid.push(item);
    else if (!seen.has(domain)) {
      seen.add(domain);
      entries.push(domain);
    }
  }
  return { entries, invalid, overflow: false };
}

const blankDependency = () => ({ kind: 'remote', repo_full: '', commit_sha: '' });

export function scanLaunchChoiceRequired(error) {
  return (
    error instanceof ApiError && error.status === 409 && error.errors?.some((item) => item?.field === 'launchPolicy')
  );
}

export default function CreateScan() {
  const navigate = useNavigate();
  const [params] = useSearchParams();
  const duplicateFromId = params.get('from')?.trim() || '';
  const isDuplicating = Boolean(duplicateFromId);
  usePageChrome(
    [
      { label: 'Scans', to: '/scans' },
      { label: isDuplicating ? 'Duplicate configuration' : 'New scan', active: true },
    ],
    null,
    []
  );

  const [refData, setRefData] = useState(null);
  const [duplicateSource, setDuplicateSource] = useState(null);
  const [loadErr, setLoadErr] = useState(null);
  const [modelCatalogError, setModelCatalogError] = useState(null);
  const [modelCatalogRetryCount, setModelCatalogRetryCount] = useState(0);
  const [rankerPreviewOpen, setRankerPreviewOpen] = useState(false);
  const [form, setForm] = useState({
    workflowId: '',
    postScriptId: '',
    postScriptIds: [],
    agentSkillIds: [],
    targetKind: 'repository',
    targetProfile: 'repository',
    repoKind: 'remote',
    repoUrl: '',
    repoLocal: '',
    commit_sha: '',
    repo_scope: 'full repository',
    targetUrl: '',
    targetDomain: '',
    targetDomains: '',
    webContextFiles: [], // In-memory imports; the API stores only parsed route metadata.
    scopeMode: 'standard',
    scopeRate: '5',
    reconPageBudget: '250',
    scopeRequestBudget: '',
    scopeDurationMinutes: '',
    targetRequestHeadersText: '',
    webGoals: '',
    scopeStates: {}, // host -> attackable | visit_only | blocked
    authProfiles: [], // [{ label, kind, role, secretRef }] — metadata only, never secrets
    controlledTestObjects: [], // Synthetic, operator-owned objects for deterministic role checks.
    dependencies: [], // [{ kind, repo_full, commit_sha }]
    configuration: '{\n  "max_files": 4000,\n  "include_tests": false\n}',
    model: '',
    model_provider: '',
    harness: '',
    thinking_effort: 'medium',
    extra: {},
    rankerIds: [],
    rankerExtra: '', // severity ranker: ordered ranker ids + per-scan custom rules
    jobLimit: '',
  });
  const [saving, setSaving] = useState(false);
  const [preflight, setPreflight] = useState({ busy: false, result: null, error: null });
  const [pendingScan, setPendingScan] = useState(null);
  const [serverErrors, setServerErrors] = useState([]);
  const [contextUploadError, setContextUploadError] = useState('');
  const [dirty, setDirty] = useState(false);
  const { allow } = useUnsavedChangesPrompt(dirty || saving);

  useEffect(() => {
    const duplicateSourceRequest = duplicateFromId
      ? /^\d+$/.test(duplicateFromId)
        ? api.scan(duplicateFromId)
        : Promise.reject(new Error('The source scan id is invalid.'))
      : Promise.resolve(null);
    Promise.all([
      api.workflows(),
      api.postScripts(),
      api.agentSkills(),
      api.severityRankers(),
      api.localRepos(),
      api.modelProviders(),
      api.modelCatalog().then(
        (catalog) => ({ catalog, error: null }),
        (error) => ({ catalog: null, error })
      ),
      duplicateSourceRequest,
    ])
      .then(
        ([
          workflows,
          postScripts,
          agentSkills,
          severityRankers,
          localRepos,
          modelProviders,
          catalogResult,
          sourceScan,
        ]) => {
          const configuredProviders = configuredModelProviders(modelProviders);
          const modelCatalog = configuredModelCatalog(catalogResult.catalog);
          setModelCatalogError(catalogResult.error);
          setModelCatalogRetryCount(0);
          setDuplicateSource(sourceScan);
          setRefData({
            workflows,
            postScripts,
            agentSkills,
            severityRankers,
            localRepos: localRepos || [],
            modelProviders: configuredProviders,
            modelCatalog,
          });
          setForm((f) => {
            if (sourceScan) {
              const draft = scanConfigurationDraft(sourceScan);
              const targetKind = draft.targetKind;
              const targetProfile = scanTargetProfile(targetKind, draft.targetProfile);
              const availablePostScripts = resourcesForManualSelection(postScripts, targetKind, targetProfile);
              const availableSkills = resourcesForManualSelection(agentSkills, targetKind, targetProfile);
              const availableRankers = resourcesForManualSelection(severityRankers, targetKind, targetProfile);
              const selectedSkills = (draft.agentSkillIds || []).filter((id) =>
                availableSkills.some((skill) => skill.id === id)
              );
              const postScriptIds = (draft.postScriptIds || []).filter((id) =>
                availablePostScripts.some((postScript) => postScript.id === id)
              );
              const defaultPostScriptIds = defaultPostScriptIdsForTarget(postScripts, targetKind, targetProfile);
              return {
                ...f,
                ...draft,
                targetProfile,
                workflowId:
                  targetKind === 'repository'
                    ? defaultWorkflowForTarget(workflows, targetProfile, draft.workflowId)
                    : AUTO_WORKFLOW_ID,
                postScriptId: postScriptIds[0] || defaultPostScriptIds[0] || '',
                postScriptIds: postScriptIds.length ? postScriptIds : defaultPostScriptIds,
                agentSkillIds: selectedSkills.length
                  ? selectedSkills
                  : defaultAgentSkillIdsForTarget(agentSkills, targetKind, targetProfile),
                rankerIds: defaultRankerIdsForTarget(availableRankers, targetKind, targetProfile),
                rankerExtra: '',
              };
            }
            const modelConfiguration = modelConfigurationForCatalog(f, configuredProviders, modelCatalog);
            const profile = scanTargetProfile(f.targetKind, f.targetProfile);
            const selectedPostScriptIds = defaultPostScriptIdsForTarget(postScripts, f.targetKind, profile);
            const availableRankers = resourcesForTarget(severityRankers, f.targetKind, profile);
            return {
              ...f,
              targetProfile: profile,
              workflowId:
                f.targetKind === 'repository'
                  ? defaultWorkflowForTarget(workflows, profile, params.get('workflow') || '')
                  : AUTO_WORKFLOW_ID,
              postScriptId: selectedPostScriptIds[0] || '',
              postScriptIds: selectedPostScriptIds,
              agentSkillIds: defaultAgentSkillIdsForTarget(agentSkills, f.targetKind, profile),
              ...modelConfiguration,
              rankerIds: defaultRankerIdsForTarget(availableRankers, f.targetKind, profile),
            };
          });
          if (sourceScan) setDirty(true);
        }
      )
      .catch(setLoadErr);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const activeModelCatalog = refData?.modelCatalog;
  const modelReferencesLoaded = refData !== null;

  useEffect(() => {
    if (!refData || modelCatalogRetryCount >= MODEL_CATALOG_RETRY_LIMIT) return undefined;

    const needsCatalogRetry = refData.modelProviders.some(
      (provider) => !modelCatalogIsReady(refData.modelCatalog, provider)
    );
    if (!needsCatalogRetry) return undefined;

    const timer = setTimeout(() => {
      api
        .modelCatalog()
        .then((catalog) => {
          setRefData((current) => (current ? { ...current, modelCatalog: configuredModelCatalog(catalog) } : current));
          setModelCatalogError(null);
        })
        .catch(setModelCatalogError)
        .finally(() => setModelCatalogRetryCount((count) => count + 1));
    }, MODEL_CATALOG_RETRY_DELAY_MS);

    return () => clearTimeout(timer);
  }, [modelCatalogRetryCount, refData]);

  useEffect(() => {
    if (!modelReferencesLoaded) return undefined;
    let active = true;
    const refresh = () =>
      Promise.all([api.modelProviders(), api.modelCatalog()])
        .then(([providerPayload, catalogPayload]) => {
          if (!active) return;
          const modelProviders = configuredModelProviders(providerPayload);
          const modelCatalog = configuredModelCatalog(catalogPayload);
          setRefData((current) => (current ? { ...current, modelProviders, modelCatalog } : current));
          setModelCatalogError(null);
          if (!isDuplicating) {
            setForm((current) => ({
              ...current,
              ...modelConfigurationForCatalog(current, modelProviders, modelCatalog),
            }));
          }
        })
        .catch((error) => active && setModelCatalogError(error));
    const timer = setInterval(refresh, 5000);
    window.addEventListener('focus', refresh);
    return () => {
      active = false;
      clearInterval(timer);
      window.removeEventListener('focus', refresh);
    };
  }, [isDuplicating, modelReferencesLoaded]);

  useEffect(() => {
    if (!activeModelCatalog || isDuplicating) return;

    setForm((f) => {
      const normalized = modelConfigurationForCatalog(f, refData?.modelProviders || [], activeModelCatalog);
      if (
        normalized.model === f.model &&
        normalized.model_provider === f.model_provider &&
        normalized.thinking_effort === f.thinking_effort &&
        normalized.harness === f.harness
      )
        return f;
      return { ...f, ...normalized };
    });
  }, [activeModelCatalog, isDuplicating, refData?.modelProviders]);

  const targetProfile = scanTargetProfile(form.targetKind, form.targetProfile);
  const workflowOptions = [
    ...(form.targetKind === 'repository' ? [] : [AUTO_WORKFLOW_OPTION]),
    ...workflowsForSelection(useNewestFirst(refData?.workflows), form.targetKind, targetProfile).filter(
      (workflow) => !isOldManagedWebWorkflow(workflow)
    ),
  ];
  const agentSkills = resourcesForManualSelection(useNewestFirst(refData?.agentSkills), form.targetKind, targetProfile);
  const postScripts = resourcesForManualSelection(useNewestFirst(refData?.postScripts), form.targetKind, targetProfile);
  const severityRankers = resourcesForManualSelection(
    useNewestFirst(refData?.severityRankers),
    form.targetKind,
    targetProfile
  );
  const agentSkillPages = usePagination(agentSkills, { pageSize: 8 });
  const postScriptPages = usePagination(postScripts, { pageSize: 8 });
  const rankerPages = usePagination(severityRankers, { pageSize: 8 });

  if (loadErr)
    return (
      <div style={{ padding: 30 }}>
        <ErrorState error={loadErr} />
      </div>
    );
  if (!refData)
    return (
      <div style={{ padding: 30 }}>
        <Spinner />
      </div>
    );

  const set = (patch) => {
    setDirty(true);
    setForm((f) => ({ ...f, ...patch }));
  };
  const addWebContextFiles = async (event) => {
    const selected = Array.from(event.target.files || []);
    event.target.value = '';
    if (!selected.length) return;
    setContextUploadError('');
    const current = form.webContextFiles || [];
    if (selected.some((file) => file.size <= 0 || file.size > MAX_WEB_CONTEXT_FILE_BYTES)) {
      setContextUploadError('Each file must be non-empty and at most 512 KiB.');
      return;
    }
    const totalBytes = [...current, ...selected].reduce((sum, file) => sum + (file.size ?? file.bytes ?? 0), 0);
    if (totalBytes > MAX_WEB_CONTEXT_TOTAL_BYTES) {
      setContextUploadError('Combined files must be at most 800 KiB.');
      return;
    }
    try {
      const imported = await Promise.all(
        selected.map(async (file) => ({
          filename: file.name,
          content: await file.text(),
          bytes: file.size,
        }))
      );
      set({ webContextFiles: [...current, ...imported] });
    } catch {
      setContextUploadError('Could not read one of the selected files.');
    }
  };
  const setExtra = (key, value) => {
    setDirty(true);
    setForm((f) => ({ ...f, extra: { ...f.extra, [key]: value } }));
  };

  // local repos as SearchSelect items (id = folder name)
  const localItems = refData.localRepos.map((r) => ({ id: r.name, ...r }));
  const localMeta = (r) => {
    if (!r) return '';
    const gitRef = r.isGit ? [r.branch || 'detached', r.commit].filter(Boolean).join(' ') : '';
    return gitRef ? `${gitRef} · folder snapshot` : 'folder snapshot';
  };

  const selectedWorkflow = refData.workflows.find((w) => w.id === form.workflowId);
  const selectedPostScriptIds = form.postScriptIds?.length
    ? form.postScriptIds
    : form.postScriptId
      ? [form.postScriptId]
      : [];
  const selectedAgentSkillCount = agentSkills.filter((skill) => form.agentSkillIds.includes(skill.id)).length;
  const selectedPostScriptCount = postScripts.filter((script) => selectedPostScriptIds.includes(script.id)).length;
  const selectedRankerCount = severityRankers.filter((ranker) => form.rankerIds.includes(ranker.id)).length;
  const expectedExtra = requiredScanExtraKeys(selectedWorkflow, refData.postScripts, selectedPostScriptIds);
  const modelProviders = refData.modelProviders;
  const hasConfiguredProvider = modelProviders.length > 0;
  const modelConfigurationValid = modelConfigurationIsValid(form, modelProviders, refData.modelCatalog);
  const missingExtra = expectedExtra.filter((k) => !(form.extra[k] && form.extra[k].trim()));

  // Severity ranker: concatenate selected rankers' content (in selection order)
  // followed by the per-scan custom rules → the final severity_ranker string.
  const rankerContentById = (rid) => refData.severityRankers.find((r) => r.id === rid)?.content || '';
  const combinedRanker = combineSeverityRanker(form.rankerIds.map(rankerContentById), form.rankerExtra);
  const toggleScanRanker = (rid) => {
    setDirty(true);
    setForm((f) => ({
      ...f,
      rankerIds: f.rankerIds.includes(rid) ? f.rankerIds.filter((x) => x !== rid) : [...f.rankerIds, rid],
    }));
  };

  const repoUrlValid = isValidRemoteRepo(form.repoUrl.trim());
  const webUrlValid = Boolean(normalizeWebUrl(form.targetUrl));
  const targetDomainValid = Boolean(normalizeDomainEntry(form.targetDomain));
  const parsedDomainList = parseDomainList(form.targetDomains);
  const domainListValid =
    parsedDomainList.entries.length > 0 && parsedDomainList.invalid.length === 0 && !parsedDomainList.overflow;
  const targetValid =
    form.targetKind === 'repository'
      ? form.repoKind === 'remote'
        ? repoUrlValid
        : !!form.repoLocal
      : form.targetKind === 'web_app'
        ? webUrlValid
        : form.targetKind === 'domain'
          ? targetDomainValid
          : domainListValid;

  const scopeHosts = (() => {
    if (form.targetKind === 'web_app') {
      const url = normalizeWebUrl(form.targetUrl);
      return url ? [new URL(url).hostname] : [];
    }
    if (form.targetKind === 'domain') {
      return domainScopeEntries(form.targetDomain);
    }
    return parsedDomainList.entries;
  })();
  const scopeStateFor = (host) => form.scopeStates[host] || 'attackable';
  const setScopeState = (host, state) => set({ scopeStates: { ...form.scopeStates, [host]: state } });
  const targetWorkflowChoices = refData.workflows.filter(
    (workflow) => isTargetWorkflowName(workflow.name) && !isOldManagedWebWorkflow(workflow)
  );
  const autoTargetWorkflowName = CURRENT_WEB_WORKFLOW;
  const targetWorkflowValue =
    form.workflowId === AUTO_WORKFLOW_ID
      ? AUTO_WORKFLOW_ID
      : selectedWorkflow && isTargetWorkflowName(selectedWorkflow.name)
        ? form.workflowId
        : '';
  const workflowValidForTarget =
    form.targetKind === 'repository'
      ? Boolean(form.workflowId && form.workflowId !== AUTO_WORKFLOW_ID)
      : Boolean(targetWorkflowValue);
  const authProfileProblems = validateAuthProfiles(form.authProfiles);
  const authProfilesValid = Object.keys(authProfileProblems).length === 0;
  const setAuthProfiles = (authProfiles) => {
    setDirty(true);
    setForm((f) => ({ ...f, authProfiles }));
  };
  const controlledTestObjects = form.controlledTestObjects || [];
  const controlledTestObjectsValid = controlledTestObjects.every((item) => {
    const url = normalizeWebUrl(item.url);
    const labels = new Set(form.authProfiles.map((profile) => profile.label));
    return (
      url &&
      labels.has(item.ownerLabel) &&
      labels.has(item.attackerLabel) &&
      item.ownerLabel !== item.attackerLabel &&
      item.responseMarker.length >= 8 &&
      item.responseMarker.length <= 128 &&
      !/[\r\n]/.test(item.responseMarker)
    );
  });
  const updateControlledTestObject = (index, patch) =>
    set({
      controlledTestObjects: controlledTestObjects.map((item, itemIndex) =>
        itemIndex === index ? { ...item, ...patch } : item
      ),
    });
  const scopeLimitsValid =
    /^\d+$/.test(form.scopeRate.trim()) &&
    Number(form.scopeRate) >= 1 &&
    Number(form.scopeRate) <= 50 &&
    /^\d+$/.test(form.reconPageBudget.trim()) &&
    Number(form.reconPageBudget) >= 10 &&
    Number(form.reconPageBudget) <= 5000 &&
    (!form.scopeRequestBudget.trim() ||
      (/^\d+$/.test(form.scopeRequestBudget.trim()) &&
        Number(form.scopeRequestBudget) >= 1 &&
        Number(form.scopeRequestBudget) <= 10_000_000)) &&
    (!form.scopeDurationMinutes.trim() ||
      (/^\d+$/.test(form.scopeDurationMinutes.trim()) &&
        Number(form.scopeDurationMinutes) >= 1 &&
        Number(form.scopeDurationMinutes) <= 43_200));
  const targetRequestHeaders = parseTargetRequestHeaders(form.targetRequestHeadersText);

  const checkTarget = async () => {
    if (preflight.busy) return;
    setPreflight({ busy: true, result: null, error: null });
    try {
      const request =
        form.targetKind === 'web_app'
          ? { target_kind: 'web_app', target_url: normalizeWebUrl(form.targetUrl) }
          : form.targetKind === 'domain'
            ? { target_kind: 'domain', target_domain: normalizeDomainEntry(form.targetDomain) }
            : { target_kind: 'domain_list', target_domains: parsedDomainList.entries };
      const result = await api.preflightTarget(request);
      const states = { ...form.scopeStates };
      for (const host of result.suggestedScope?.hosts || []) states[host.value] = host.state;
      setDirty(true);
      set({ scopeStates: states });
      setPreflight({ busy: false, result, error: null });
    } catch (e) {
      setPreflight({ busy: false, result: null, error: e.message });
    }
  };

  const dependencyEmpty = (dep) => {
    if ((dep.kind || 'remote') === 'local') return !dep.repo_full;
    return !`${dep.repo_full || ''}`.trim() && !`${dep.commit_sha || ''}`.trim();
  };
  const dependencyValid = (dep) => {
    if (dependencyEmpty(dep)) return true;
    return (dep.kind || 'remote') === 'remote' ? isValidRemoteRepo(dep.repo_full) : !!dep.repo_full;
  };
  const dependenciesValid = form.dependencies.every(dependencyValid);
  const parsedJobLimit = Number(form.jobLimit);
  const jobLimitValid =
    !form.jobLimit.trim() || (/^\d+$/.test(form.jobLimit.trim()) && parsedJobLimit >= 1 && parsedJobLimit <= 1_000_000);
  const normalizedDependencies = () =>
    form.dependencies
      .filter((dep) => !dependencyEmpty(dep))
      .map((dep) =>
        (dep.kind || 'remote') === 'remote'
          ? {
              kind: 'remote',
              repo_full: normalizeGithubRepo(dep.repo_full),
              commit_sha: `${dep.commit_sha || ''}`.trim() || 'HEAD',
            }
          : { kind: 'local', repo_full: dep.repo_full, commit_sha: null }
      );

  const canCreate =
    hasConfiguredProvider &&
    modelConfigurationValid &&
    workflowValidForTarget &&
    selectedPostScriptIds.length > 0 &&
    targetValid &&
    (form.targetKind === 'repository' || scopeLimitsValid) &&
    (form.targetKind === 'repository' || targetRequestHeaders.errors.length === 0) &&
    (form.targetKind === 'repository' || authProfilesValid) &&
    (form.targetKind === 'repository' || controlledTestObjectsValid) &&
    dependenciesValid &&
    jobLimitValid &&
    missingExtra.length === 0 &&
    !!combinedRanker.trim() &&
    !saving;

  const addDep = () => {
    setDirty(true);
    setForm((f) => ({ ...f, dependencies: [...f.dependencies, blankDependency()] }));
  };
  const updateDep = (idx, patch) => {
    setDirty(true);
    setForm((f) => ({
      ...f,
      dependencies: f.dependencies.map((dep, i) => (i === idx ? { ...dep, ...patch } : dep)),
    }));
  };
  const removeDep = (idx) => {
    setDirty(true);
    setForm((f) => ({ ...f, dependencies: f.dependencies.filter((_, i) => i !== idx) }));
  };
  const addDepOnEnter = (e, dep) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      if (!dependencyEmpty(dep) && dependencyValid(dep)) addDep();
    }
  };

  const submitScan = async (payload) => {
    setSaving(true);
    setServerErrors([]);
    try {
      await api.createScan(payload);
      allow();
      navigate('/scans');
    } catch (e) {
      if (scanLaunchChoiceRequired(e) && !payload.launchPolicy) {
        setPendingScan(payload);
      } else if (e instanceof ApiError) {
        setServerErrors(e.errors?.map((x) => `${x.field}: ${x.message}`) || [e.message]);
      } else {
        setServerErrors([e.message]);
      }
      setSaving(false);
    }
  };

  const create = () => {
    if (!canCreate) return;
    let configuration = form.configuration;
    if (typeof form.configuration === 'string') {
      try {
        configuration = form.configuration.trim() ? JSON.parse(form.configuration) : {};
      } catch {
        configuration = form.configuration;
      }
    }
    if (configuration && typeof configuration === 'object' && !Array.isArray(configuration)) {
      configuration = {
        ...configuration,
        target_profile: targetProfile,
        post_script_ids: selectedPostScriptIds,
        agent_skill_ids: form.agentSkillIds,
        severity_ranker_ids: form.rankerIds,
        severity_ranker_extra: form.rankerExtra,
      };
    }
    const targetPayload =
      form.targetKind === 'repository'
        ? {
            repo_kind: form.repoKind,
            repo_full: form.repoKind === 'remote' ? normalizeGithubRepo(form.repoUrl) : form.repoLocal,
            commit_sha: form.repoKind === 'remote' ? form.commit_sha.trim() || 'HEAD' : undefined,
          }
        : form.targetKind === 'web_app'
          ? {
              repo_kind: 'web',
              repo_full: normalizeWebUrl(form.targetUrl),
              commit_sha: 'LIVE_TARGET',
              target_kind: 'web_app',
              target_url: normalizeWebUrl(form.targetUrl),
            }
          : form.targetKind === 'domain'
            ? {
                repo_kind: 'web',
                repo_full: normalizeDomainEntry(form.targetDomain),
                commit_sha: 'LIVE_TARGET',
                target_kind: 'domain',
                target_domain: normalizeDomainEntry(form.targetDomain),
              }
            : {
                repo_kind: 'web',
                repo_full: parsedDomainList.entries[0] || '',
                commit_sha: 'LIVE_TARGET',
                target_kind: 'domain_list',
                target_domains: parsedDomainList.entries,
              };
    const payload = {
      workflowId: form.workflowId === AUTO_WORKFLOW_ID ? 'auto' : form.workflowId,
      autoWorkflow: form.workflowId === AUTO_WORKFLOW_ID,
      target_profile: targetProfile,
      postScriptId: selectedPostScriptIds[0],
      agentSkillIds: form.agentSkillIds,
      ...targetPayload,
      repo_scope: form.targetKind === 'repository' ? form.repo_scope : 'web target',
      dependencies: form.targetKind === 'repository' ? normalizedDependencies() : [],
      ...(form.targetKind !== 'repository'
        ? {
            scope_policy: {
              mode: form.scopeMode,
              hosts: scopeHosts.map((host) => ({
                value: host,
                state: scopeStateFor(host),
                source: 'uploaded',
              })),
              rate_limit_rps: Number(form.scopeRate),
              max_recon_pages: Number(form.reconPageBudget),
              ...(form.scopeRequestBudget.trim() ? { max_total_requests: Number(form.scopeRequestBudget) } : {}),
              ...(form.scopeDurationMinutes.trim()
                ? { max_duration_seconds: Number(form.scopeDurationMinutes) * 60 }
                : {}),
              goals: form.webGoals
                .split(/\r?\n/)
                .map((goal) => goal.trim())
                .filter(Boolean)
                .slice(0, 20),
            },
            ...(targetRequestHeaders.headers.length ? { target_request_headers: targetRequestHeaders.headers } : {}),
            ...(form.webContextFiles?.length
              ? { web_context_files: form.webContextFiles.map(({ filename, content }) => ({ filename, content })) }
              : {}),
            ...(form.authProfiles.length ? { auth_profiles: authProfilesPayload(form.authProfiles) } : {}),
            ...(controlledTestObjects.length
              ? {
                  controlled_test_objects: controlledTestObjects.map((item) => ({
                    url: normalizeWebUrl(item.url),
                    owner_label: item.ownerLabel,
                    attacker_label: item.attackerLabel,
                    response_marker: item.responseMarker,
                    ...(item.propertyName?.trim() ? { property_name: item.propertyName.trim() } : {}),
                  })),
                }
              : {}),
          }
        : {}),
      configuration,
      model: form.model,
      model_provider: form.model_provider,
      harness: form.harness,
      thinking_effort: form.thinking_effort,
      severity_ranker: combinedRanker,
      severity_ranker_extra: form.rankerExtra,
      severity_ranker_ids: form.rankerIds,
      extra: form.extra,
      jobLimit: form.jobLimit.trim() ? Number(form.jobLimit) : null,
    };
    submitScan(payload);
  };

  const chooseLaunchPolicy = (launchPolicy) => {
    if (!pendingScan || saving) return;
    const payload = { ...pendingScan, launchPolicy };
    setPendingScan(null);
    submitScan(payload);
  };

  const blockedLabel = !hasConfiguredProvider
    ? 'Add a provider in Accounts'
    : !modelConfigurationValid
      ? 'Complete the model configuration'
      : !workflowValidForTarget
        ? form.targetKind === 'repository'
          ? 'Select a workflow'
          : 'Choose Auto or a web-target workflow'
        : selectedPostScriptIds.length === 0
          ? 'Select a post-script'
          : !targetValid
            ? form.targetKind === 'web_app'
              ? 'Enter a valid target URL'
              : form.targetKind === 'domain'
                ? 'Enter a valid domain'
                : form.targetKind === 'domain_list'
                  ? 'Add at least one valid domain'
                  : form.repoKind === 'remote'
                    ? 'Enter a valid repo'
                    : 'Select a local repository'
            : !dependenciesValid
              ? 'Fix dependency rows'
              : !jobLimitValid
                ? 'Fix maximum model jobs'
                : missingExtra.length
                  ? `Fill ${missingExtra.length} required extra`
                  : !combinedRanker.trim()
                    ? 'Add severity ranking rules'
                    : 'Create scan';

  const togglePostScript = (id) => {
    setDirty(true);
    setForm((f) => {
      const current = f.postScriptIds?.length ? f.postScriptIds : f.postScriptId ? [f.postScriptId] : [];
      const next = current.includes(id) ? current.filter((x) => x !== id) : [...current, id];
      return { ...f, postScriptIds: next, postScriptId: next[0] || '' };
    });
  };
  const toggleAgentSkill = (id) => {
    setDirty(true);
    setForm((f) => {
      const current = f.agentSkillIds || [];
      const next = current.includes(id) ? current.filter((x) => x !== id) : [...current, id];
      return { ...f, agentSkillIds: next };
    });
  };
  const setAllPostScripts = (selected) => {
    const ids = selected ? postScripts.map((item) => item.id) : [];
    set({ postScriptIds: ids, postScriptId: ids[0] || '' });
  };
  const setAllAgentSkills = (selected) => {
    set({ agentSkillIds: selected ? agentSkills.map((item) => item.id) : [] });
  };
  const setAllRankers = (selected) => {
    set({ rankerIds: selected ? severityRankers.map((item) => item.id) : [] });
  };

  return (
    <div
      className="create-scan-page"
      style={{ display: 'flex', flexDirection: 'column', height: '100%', minHeight: 0 }}
    >
      <div className="create-scan-body" style={{ flex: 1, overflowY: 'auto', padding: '30px 32px' }}>
        <div className="create-scan-content" style={{ maxWidth: 780 }}>
          <div style={{ fontSize: 25, fontWeight: 600, letterSpacing: '-0.02em' }}>
            {isDuplicating ? 'Duplicate scan configuration' : 'New scan'}
          </div>
          <div style={{ fontSize: 14, color: 'var(--text-2)', margin: '3px 0 26px' }}>
            {isDuplicating
              ? 'Review the copied configuration, make any changes, then create a new scan.'
              : 'Point a workflow at a repository. The engine queues it and runs every step.'}
          </div>

          {duplicateSource && (
            <div
              role="note"
              style={{
                border: '1px solid var(--accent)',
                borderRadius: 10,
                padding: '12px 14px',
                background: 'var(--accent-subtle)',
                color: 'var(--text-2)',
                fontSize: 12.5,
                lineHeight: 1.5,
                marginBottom: 24,
              }}
            >
              Configuration copied from{' '}
              <Link to={`/scans/${duplicateSource.id}`} style={{ color: 'var(--accent)', fontWeight: 600 }}>
                {duplicateSource.repoDisplay || duplicateSource.repoFull || `scan ${duplicateSource.id}`}
              </Link>
              . Results, logs, status, attempts, and timestamps are not copied.
            </div>
          )}

          <Label>1 · WORKFLOW</Label>
          <div style={{ marginBottom: 28 }}>
            <SearchSelect
              items={workflowOptions}
              value={form.workflowId}
              onChange={(id) => set({ workflowId: id })}
              placeholder="Search workflows…"
              renderTrigger={(w) => (
                <span style={{ display: 'flex', alignItems: 'center', gap: 10, minWidth: 0 }}>
                  <span className="mono" style={{ fontWeight: 600, fontSize: 14 }}>
                    {w?.name || 'Select workflow'}
                  </span>
                  {w && (
                    <span className="mono" style={{ fontSize: 11, color: 'var(--text-3)' }}>
                      {w.stepCount} steps
                    </span>
                  )}
                </span>
              )}
              renderItem={(w) => (
                <div style={{ minWidth: 0 }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                    <span className="mono" style={{ fontWeight: 600, fontSize: 13 }}>
                      {w.name}
                    </span>
                    <span className="mono" style={{ fontSize: 10.5, color: 'var(--text-3)' }}>
                      {w.stepCount} steps
                    </span>
                  </div>
                  <div style={{ fontSize: 12, color: 'var(--text-2)', marginTop: 3 }}>{w.description}</div>
                  <ResourceProvenance resource={w} />
                </div>
              )}
              filter={(w, q) => w.name.toLowerCase().includes(q) || (w.description || '').toLowerCase().includes(q)}
            />
          </div>

          {/* ===================== TARGET ===================== */}
          <Label>2 · TARGET</Label>
          <Pills
            value={form.targetKind}
            onChange={(kind) => {
              const profile = scanTargetProfile(kind, kind === 'repository' ? form.targetProfile : 'web2');
              const workflowId =
                kind === 'repository' ? defaultWorkflowForTarget(refData.workflows, profile) : AUTO_WORKFLOW_ID;
              const postScriptIds = defaultPostScriptIdsForTarget(refData.postScripts, kind, profile);
              const nextSkills = resourcesForManualSelection(refData.agentSkills, kind, profile);
              const nextRankers = resourcesForManualSelection(refData.severityRankers, kind, profile);
              const retainedSkills = form.agentSkillIds.filter((id) => nextSkills.some((skill) => skill.id === id));
              set({
                targetKind: kind,
                targetProfile: profile,
                workflowId,
                postScriptId: postScriptIds[0] || '',
                postScriptIds,
                agentSkillIds: retainedSkills.length
                  ? retainedSkills
                  : defaultAgentSkillIdsForTarget(refData.agentSkills, kind, profile),
                rankerIds: defaultRankerIdsForTarget(nextRankers, kind, profile),
                rankerExtra: '',
              });
            }}
            options={[
              ['repository', 'Repository'],
              ['web_app', 'Web app'],
              ['domain', 'Domain'],
              ['domain_list', 'Domain list'],
            ]}
          />

          {form.targetKind === 'repository' ? (
            <div style={{ margin: '12px 0 18px', maxWidth: 460 }}>
              <Field label="hunt profile">
                <select
                  value={form.targetProfile}
                  onChange={(event) => {
                    const profile = event.target.value;
                    const workflowId = defaultWorkflowForTarget(refData.workflows, profile);
                    const postScriptIds = defaultPostScriptIdsForTarget(refData.postScripts, 'repository', profile);
                    const nextSkills = resourcesForManualSelection(refData.agentSkills, 'repository', profile);
                    const nextRankers = resourcesForManualSelection(refData.severityRankers, 'repository', profile);
                    const retainedSkills = form.agentSkillIds.filter((id) =>
                      nextSkills.some((skill) => skill.id === id)
                    );
                    set({
                      targetProfile: profile,
                      workflowId,
                      postScriptId: postScriptIds[0] || '',
                      postScriptIds,
                      agentSkillIds: retainedSkills.length
                        ? retainedSkills
                        : defaultAgentSkillIdsForTarget(refData.agentSkills, 'repository', profile),
                      rankerIds: defaultRankerIdsForTarget(nextRankers, 'repository', profile),
                      rankerExtra: '',
                    });
                  }}
                  style={{
                    width: '100%',
                    height: 38,
                    borderRadius: 8,
                    border: '1px solid var(--border)',
                    background: 'var(--surface)',
                    color: 'var(--text)',
                    padding: '0 10px',
                  }}
                >
                  {REPOSITORY_PROFILES.map(([value, label]) => (
                    <option key={value} value={value}>
                      {label}
                    </option>
                  ))}
                </select>
              </Field>
              <div style={{ fontSize: 11.5, color: 'var(--text-3)', marginTop: 5 }}>
                Filters the default resource pack. General source code can also select Web3 workflows and resources
                explicitly; the hunt profile stays General. PAH and Web3 skills, post-scripts, and rankers remain
                selectable under every hunt profile.
              </div>
            </div>
          ) : (
            <div className="mono" style={{ fontSize: 11.5, color: 'var(--text-3)', margin: '10px 0 18px' }}>
              Web2 live target profile · resources are filtered for browser and API hunting.
            </div>
          )}

          <div className="mono" style={{ fontSize: 11.5, color: 'var(--text-3)', margin: '-10px 0 18px' }}>
            All non-stale PAH and Web3 skills, post-scripts, and rankers are available under any hunt profile. PAH Full
            Audit is available for General source code and Web3 repository scans.
          </div>

          {form.targetKind === 'repository' && (
            <>
              <Pills
                value={form.repoKind}
                onChange={(k) => set({ repoKind: k })}
                options={[
                  ['remote', 'Remote'],
                  ['local', 'Local'],
                ]}
              />

              {form.repoKind === 'remote' ? (
                <div
                  className="create-scan-two-column"
                  style={{ display: 'grid', gridTemplateColumns: '2fr 1fr', gap: 12, marginBottom: 12 }}
                >
                  <Field label="repository">
                    <Input
                      value={form.repoUrl}
                      onChange={(e) => set({ repoUrl: e.target.value })}
                      onBlur={() => set({ repoUrl: formatRemoteRepoInput(form.repoUrl) })}
                      placeholder="https://github.com/org/repo"
                      mono
                      style={{ borderColor: form.repoUrl && !repoUrlValid ? 'var(--fail)' : 'var(--border)' }}
                    />
                    {form.repoUrl && !repoUrlValid && <FieldError>Use owner/repo or a GitHub URL.</FieldError>}
                  </Field>
                  <Field label="commit_sha">
                    <Input
                      value={form.commit_sha}
                      onChange={(e) => set({ commit_sha: e.target.value })}
                      placeholder="HEAD"
                      mono
                    />
                  </Field>
                </div>
              ) : (
                <div style={{ marginBottom: 12 }}>
                  <Field label="local repository">
                    <SearchSelect
                      height={38}
                      items={localItems}
                      value={form.repoLocal}
                      onChange={(name) => set({ repoLocal: name })}
                      placeholder="Search local repos…"
                      emptyText="No local repos found under the configured root."
                      renderTrigger={(r) => (
                        <span style={{ display: 'flex', alignItems: 'center', gap: 9, minWidth: 0 }}>
                          <span className="mono" style={{ fontSize: 13, color: r ? 'var(--text)' : 'var(--text-3)' }}>
                            {r?.name || 'Select a local repository'}
                          </span>
                          {r && (
                            <span className="mono" style={{ fontSize: 11, color: 'var(--text-3)' }}>
                              {localMeta(r)}
                            </span>
                          )}
                        </span>
                      )}
                      renderItem={(r) => (
                        <div style={{ minWidth: 0 }}>
                          <div className="mono" style={{ fontWeight: 600, fontSize: 12.5 }}>
                            {r.name}
                          </div>
                          <div className="mono" style={{ fontSize: 10.5, color: 'var(--text-3)', marginTop: 2 }}>
                            {r.path} · {localMeta(r) || 'not a git repo'}
                          </div>
                        </div>
                      )}
                      filter={(r, q) => r.name.toLowerCase().includes(q)}
                    />
                  </Field>
                  <div
                    style={{
                      display: 'flex',
                      alignItems: 'flex-start',
                      gap: 7,
                      fontSize: 11.5,
                      color: 'var(--text-3)',
                      marginTop: 7,
                      lineHeight: 1.5,
                    }}
                  >
                    <span style={{ flex: 'none' }}>ⓘ</span>
                    At scan start, open·kritt takes one snapshot of this folder, including modified and untracked files
                    but excluding .git. Git is not required. The selected model provider receives the snapshot contents;
                    create a new scan to capture later changes.
                  </div>
                </div>
              )}

              <div style={{ marginBottom: 28 }}>
                <Field label="repo_scope">
                  <Input value={form.repo_scope} onChange={(e) => set({ repo_scope: e.target.value })} />
                </Field>
              </div>
            </>
          )}

          {form.targetKind !== 'repository' && (
            <div style={{ marginBottom: 28 }}>
              {form.targetKind === 'web_app' && (
                <Field label="start URL">
                  <Input
                    value={form.targetUrl}
                    onChange={(e) => set({ targetUrl: e.target.value })}
                    placeholder="https://app.example.com"
                    mono
                    style={{ borderColor: form.targetUrl && !webUrlValid ? 'var(--fail)' : 'var(--border)' }}
                  />
                  {form.targetUrl && !webUrlValid && <FieldError>Use an http(s) URL.</FieldError>}
                </Field>
              )}

              {form.targetKind === 'domain' && (
                <Field label="domain (includes subdomains)">
                  <Input
                    value={form.targetDomain}
                    onChange={(e) => set({ targetDomain: e.target.value })}
                    placeholder="example.com or *.example.com"
                    mono
                    style={{
                      borderColor: form.targetDomain && !targetDomainValid ? 'var(--fail)' : 'var(--border)',
                    }}
                  />
                  {form.targetDomain && !targetDomainValid && (
                    <FieldError>Use a domain such as example.com.</FieldError>
                  )}
                </Field>
              )}

              {form.targetKind === 'domain_list' && (
                <Field label="domains">
                  <textarea
                    value={form.targetDomains}
                    onChange={(e) => set({ targetDomains: e.target.value })}
                    placeholder={'example.com\napi.example.com\n*.staging.example.com'}
                    spellCheck={false}
                    className="mono"
                    style={{
                      width: '100%',
                      minHeight: 120,
                      padding: 10,
                      borderRadius: 9,
                      border: `1px solid ${parsedDomainList.invalid.length || parsedDomainList.overflow ? 'var(--fail)' : 'var(--border)'}`,
                      background: 'var(--surface-2)',
                      color: 'var(--text)',
                      fontSize: 12.5,
                      resize: 'vertical',
                    }}
                  />
                  {parsedDomainList.overflow ? (
                    <FieldError>A scan accepts at most 200 domains. Remove extra entries to continue.</FieldError>
                  ) : parsedDomainList.invalid.length > 0 ? (
                    <FieldError>
                      Not valid: {parsedDomainList.invalid.slice(0, 5).join(', ')}
                      {parsedDomainList.invalid.length > 5 ? ` and ${parsedDomainList.invalid.length - 5} more` : ''}
                    </FieldError>
                  ) : (
                    <div style={{ fontSize: 11.5, color: 'var(--text-3)', marginTop: 6 }}>
                      {parsedDomainList.entries.length} domain{parsedDomainList.entries.length === 1 ? '' : 's'}
                      {' · max 200 · one per line, comma, or space · wildcards like *.example.com are allowed'}
                    </div>
                  )}
                </Field>
              )}

              <div
                style={{
                  border: '1px solid var(--border)',
                  borderRadius: 12,
                  background: 'var(--surface-2)',
                  padding: 14,
                  marginTop: 14,
                }}
              >
                <div
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    gap: 10,
                    flexWrap: 'wrap',
                  }}
                >
                  <div>
                    <div style={{ fontSize: 12.5, fontWeight: 600 }}>Scope</div>
                    <div style={{ fontSize: 11.5, color: 'var(--text-3)', marginTop: 2 }}>
                      Anything not listed is blocked. Discovery never widens it on its own.
                    </div>
                  </div>
                  <Button
                    variant="subtle"
                    style={{ height: 30 }}
                    onClick={checkTarget}
                    disabled={preflight.busy || !targetValid}
                  >
                    {preflight.busy ? 'Checking…' : 'Check target'}
                  </Button>
                </div>

                <div style={{ display: 'flex', gap: 8, marginTop: 12 }}>
                  <Pills
                    small
                    noMargin
                    value={form.scopeMode}
                    onChange={(mode) => set({ scopeMode: mode })}
                    options={[
                      ['standard', 'Standard'],
                      ['permissive', 'Permissive'],
                    ]}
                  />
                </div>
                <div style={{ fontSize: 11.5, color: 'var(--text-3)', marginTop: 6 }}>
                  {form.scopeMode === 'permissive'
                    ? 'Permissive allows state-changing methods (PUT/PATCH/DELETE).'
                    : 'Standard is read-only for state-changing methods.'}
                </div>

                {scopeHosts.length > 0 ? (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 6, marginTop: 12 }}>
                    {scopeHosts.map((host) => (
                      <div
                        key={host}
                        style={{
                          display: 'flex',
                          alignItems: 'center',
                          justifyContent: 'space-between',
                          gap: 10,
                          padding: '7px 9px',
                          borderRadius: 8,
                          border: '1px solid var(--border)',
                          background: 'var(--surface)',
                        }}
                      >
                        <span className="mono" style={{ fontSize: 12, minWidth: 0, overflowWrap: 'anywhere' }}>
                          {host}
                        </span>
                        <select
                          value={scopeStateFor(host)}
                          onChange={(e) => setScopeState(host, e.target.value)}
                          aria-label={`Scope state for ${host}`}
                          style={{
                            height: 28,
                            borderRadius: 7,
                            border: '1px solid var(--border)',
                            background: 'var(--surface-2)',
                            color: 'var(--text)',
                            fontSize: 12,
                          }}
                        >
                          <option value="attackable">Attackable</option>
                          <option value="visit_only">Allow visit</option>
                          <option value="blocked">Blocked</option>
                        </select>
                      </div>
                    ))}
                  </div>
                ) : (
                  <div style={{ fontSize: 11.5, color: 'var(--text-3)', marginTop: 12 }}>
                    Enter a valid target to see its hosts.
                  </div>
                )}

                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10, marginTop: 12 }}>
                  <Field label="maximum request rate per second (total)" small>
                    <Input
                      mono
                      small
                      value={form.scopeRate}
                      onChange={(e) => set({ scopeRate: e.target.value })}
                      style={{ borderColor: scopeLimitsValid ? 'var(--border)' : 'var(--fail)' }}
                    />
                  </Field>
                  <Field label="recursive recon page budget" small>
                    <Input
                      mono
                      small
                      value={form.reconPageBudget}
                      onChange={(e) => set({ reconPageBudget: e.target.value })}
                    />
                  </Field>
                </div>
                {!scopeLimitsValid && (
                  <FieldError>
                    Use a rate of 1–50 per second and a page budget of 10–5,000. Optional request and duration caps must
                    be whole numbers within their stated ranges.
                  </FieldError>
                )}

                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10, marginTop: 10 }}>
                  <Field label="total request budget (optional)" small>
                    <Input
                      mono
                      small
                      value={form.scopeRequestBudget}
                      onChange={(e) => set({ scopeRequestBudget: e.target.value })}
                      placeholder="No cap"
                    />
                  </Field>
                  <Field label="duration cap in minutes (optional)" small>
                    <Input
                      mono
                      small
                      value={form.scopeDurationMinutes}
                      onChange={(e) => set({ scopeDurationMinutes: e.target.value })}
                      placeholder="No cap"
                    />
                  </Field>
                </div>
                <Field label="hunt goals (optional, one per line)" small>
                  <textarea
                    value={form.webGoals}
                    onChange={(e) => set({ webGoals: e.target.value })}
                    placeholder={
                      'e.g. Check whether the upload form permits stored content execution\nCompare project and administrator access to the same test record'
                    }
                    style={{
                      width: '100%',
                      minHeight: 76,
                      padding: 10,
                      borderRadius: 9,
                      border: '1px solid var(--border)',
                      background: 'var(--surface-2)',
                      color: 'var(--text)',
                      fontSize: 12.5,
                      resize: 'vertical',
                    }}
                  />
                  <div style={{ fontSize: 11, color: 'var(--text-3)', marginTop: 5 }}>
                    Goals guide prioritization; they do not count as evidence. Scope remains frozen to the hosts above.
                  </div>
                </Field>

                <Field label="send with every request (optional, one header per line)" small>
                  <textarea
                    value={form.targetRequestHeadersText}
                    onChange={(e) => set({ targetRequestHeadersText: e.target.value })}
                    placeholder="X-Bug-Bounty: researcher-name"
                    autoComplete="off"
                    spellCheck={false}
                    style={{
                      width: '100%',
                      minHeight: 58,
                      padding: 10,
                      borderRadius: 9,
                      border: `1px solid ${targetRequestHeaders.errors.length ? 'var(--fail)' : 'var(--border)'}`,
                      background: 'var(--surface-2)',
                      color: 'var(--text)',
                      fontSize: 12.5,
                      fontFamily: 'var(--font-mono)',
                      resize: 'vertical',
                    }}
                  />
                  {targetRequestHeaders.errors.map((error) => (
                    <FieldError key={error}>{error}</FieldError>
                  ))}
                  <div style={{ fontSize: 11, color: 'var(--text-3)', marginTop: 5 }}>
                    Stored privately and sent only to selected attackable HTTPS hosts through PAH managed browser and
                    broker requests.
                  </div>
                </Field>

                {preflight.error && <FieldError>{preflight.error}</FieldError>}
                {preflight.result && (
                  <div style={{ marginTop: 10, fontSize: 11.5, lineHeight: 1.6, color: 'var(--text-2)' }}>
                    {preflight.result.targets?.map((target) => (
                      <div key={target.host} className="mono">
                        {target.state === 'blocked' ? '✕' : target.reachable ? '✓' : '…'} {target.host}
                        {target.addresses?.length ? ` → ${target.addresses.join(', ')}` : ''}
                        {target.reason ? ` · ${target.reason}` : ''}
                      </div>
                    ))}
                    {preflight.result.warnings?.map((warning) => (
                      <div key={warning} style={{ color: 'var(--pend)' }}>
                        {warning}
                      </div>
                    ))}
                  </div>
                )}

                <div
                  style={{
                    display: 'flex',
                    alignItems: 'flex-start',
                    gap: 7,
                    fontSize: 11.5,
                    color: 'var(--text-3)',
                    marginTop: 12,
                    lineHeight: 1.5,
                  }}
                >
                  <span style={{ flex: 'none' }}>ⓘ</span>
                  The engine routes target traffic through an enforcing proxy; out-of-scope hosts are rejected and
                  logged. Docker scans use a per-job internal network with the proxy as the only egress path. Only test
                  systems you are authorized to test.
                </div>
              </div>

              <div
                style={{
                  border: '1px solid var(--border)',
                  borderRadius: 12,
                  background: 'var(--surface-2)',
                  padding: 14,
                  marginTop: 14,
                }}
              >
                <div style={{ fontSize: 12.5, fontWeight: 600 }}>API and request context (optional)</div>
                <div style={{ fontSize: 11.5, color: 'var(--text-3)', marginTop: 4, lineHeight: 1.5 }}>
                  Import OpenAPI/Swagger JSON, HAR, Postman JSON, Burp XML, or GraphQL schema files. Open·kritt keeps
                  only in-scope routes, methods, and parameter names; it discards request headers, cookies, query
                  values, and body values. Path values are retained as route evidence, so remove captures containing
                  reset links or other path-embedded secrets before importing. Keep credentials in Auth profiles.
                </div>
                <input
                  type="file"
                  accept=".json,.har,.xml,.graphql,.gql,.txt,application/json,application/xml"
                  multiple
                  onChange={addWebContextFiles}
                  aria-label="Import API or request context files"
                  style={{ marginTop: 10, maxWidth: '100%', fontSize: 12 }}
                />
                {contextUploadError && <FieldError>{contextUploadError}</FieldError>}
                {form.webContextFiles?.length > 0 && (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 6, marginTop: 10 }}>
                    {form.webContextFiles.map((file, index) => (
                      <div
                        key={`${file.filename}-${index}`}
                        style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10 }}
                      >
                        <span className="mono" style={{ fontSize: 11.5, overflowWrap: 'anywhere' }}>
                          {file.filename} · {Math.ceil((file.bytes || 0) / 1024)} KiB
                        </span>
                        <Button
                          variant="subtle"
                          style={{ height: 26, flex: 'none' }}
                          onClick={() => set({ webContextFiles: form.webContextFiles.filter((_, i) => i !== index) })}
                          aria-label={`Remove ${file.filename}`}
                        >
                          Remove
                        </Button>
                      </div>
                    ))}
                  </div>
                )}
                <div style={{ fontSize: 11, color: 'var(--text-3)', marginTop: 8 }}>
                  Up to 5 files · 512 KiB each · 800 KiB combined. Imported routes are filtered against the frozen
                  scope.
                </div>
              </div>

              <div style={{ marginTop: 14 }}>
                <AuthProfilesEditor
                  profiles={form.authProfiles}
                  onChange={setAuthProfiles}
                  automaticDefault={form.targetKind !== 'repository'}
                />
              </div>

              <div
                style={{
                  border: '1px solid var(--border)',
                  borderRadius: 12,
                  background: 'var(--surface-2)',
                  padding: 14,
                  marginTop: 14,
                }}
              >
                <div style={{ fontSize: 12.5, fontWeight: 600 }}>Controlled test objects (optional)</div>
                <div style={{ fontSize: 11.5, color: 'var(--text-3)', marginTop: 4, lineHeight: 1.5 }}>
                  Add a synthetic object URL, the test identity that owns it, a second test identity, and a unique
                  marker that appears only in that object. The deterministic validator compares only these configured
                  identities and this marker; it does not enumerate other records.
                </div>
                {controlledTestObjects.map((item, index) => (
                  <div
                    key={`controlled-${index}`}
                    style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 8, marginTop: 10 }}
                  >
                    <Field label="controlled object URL" small>
                      <Input
                        small
                        mono
                        value={item.url}
                        onChange={(event) => updateControlledTestObject(index, { url: event.target.value })}
                        placeholder="https://app.example.com/api/records/TEST-ID"
                      />
                    </Field>
                    <Field label="owner identity" small>
                      <select
                        value={item.ownerLabel}
                        onChange={(event) => updateControlledTestObject(index, { ownerLabel: event.target.value })}
                        style={{ width: '100%', height: 32, borderRadius: 7, border: '1px solid var(--border)' }}
                      >
                        <option value="">Choose profile</option>
                        {form.authProfiles.map((profile) => (
                          <option key={profile.label} value={profile.label}>
                            {profile.label}
                          </option>
                        ))}
                      </select>
                    </Field>
                    <Field label="comparison identity" small>
                      <select
                        value={item.attackerLabel}
                        onChange={(event) => updateControlledTestObject(index, { attackerLabel: event.target.value })}
                        style={{ width: '100%', height: 32, borderRadius: 7, border: '1px solid var(--border)' }}
                      >
                        <option value="">Choose profile</option>
                        {form.authProfiles.map((profile) => (
                          <option
                            key={profile.label}
                            value={profile.label}
                            disabled={profile.label === item.ownerLabel}
                          >
                            {profile.label}
                          </option>
                        ))}
                      </select>
                    </Field>
                    <Field label="synthetic response marker" small>
                      <Input
                        small
                        value={item.responseMarker}
                        onChange={(event) => updateControlledTestObject(index, { responseMarker: event.target.value })}
                        placeholder="PAH-CANARY-unique-value"
                      />
                    </Field>
                    <Field label="JSON property path (for BOPLA)" small>
                      <Input
                        small
                        mono
                        value={item.propertyName || ''}
                        onChange={(event) => updateControlledTestObject(index, { propertyName: event.target.value })}
                        placeholder="profile.privateNote"
                      />
                    </Field>
                    <div style={{ gridColumn: '1 / -1', display: 'flex', justifyContent: 'flex-end' }}>
                      <Button
                        variant="subtle"
                        style={{ height: 28 }}
                        onClick={() =>
                          set({
                            controlledTestObjects: controlledTestObjects.filter((_, itemIndex) => itemIndex !== index),
                          })
                        }
                      >
                        Remove object
                      </Button>
                    </div>
                  </div>
                ))}
                {controlledTestObjects.length < 25 && (
                  <Button
                    variant="subtle"
                    style={{ height: 30, marginTop: 10 }}
                    onClick={() =>
                      set({
                        controlledTestObjects: [
                          ...controlledTestObjects,
                          { url: '', ownerLabel: '', attackerLabel: '', responseMarker: '' },
                        ],
                      })
                    }
                  >
                    Add controlled object
                  </Button>
                )}
                {!controlledTestObjectsValid && controlledTestObjects.length > 0 && (
                  <FieldError>
                    Complete each row with an in-scope URL, two different profiles, and an 8–128 character marker.
                  </FieldError>
                )}
              </div>

              <div
                style={{
                  border: '1px solid var(--border)',
                  borderRadius: 12,
                  background: 'var(--surface-2)',
                  padding: 14,
                  marginTop: 14,
                }}
              >
                <div style={{ fontSize: 12.5, fontWeight: 600 }}>Target workflow</div>
                <div style={{ fontSize: 11.5, color: 'var(--text-3)', marginTop: 2 }}>
                  Auto writes a workflow named after this target. You can also reuse one already written for a host.
                </div>
                <select
                  value={targetWorkflowValue}
                  onChange={(e) => set({ workflowId: e.target.value })}
                  aria-label="Target workflow"
                  style={{
                    width: '100%',
                    height: 36,
                    marginTop: 10,
                    padding: '0 8px',
                    borderRadius: 7,
                    border: '1px solid var(--border)',
                    background: 'var(--surface)',
                    color: 'var(--text)',
                    fontSize: 12.5,
                  }}
                >
                  <option value={AUTO_WORKFLOW_ID}>Auto — shared Web2 campaign</option>
                  {targetWorkflowChoices.map((workflow) => (
                    <option key={workflow.id} value={workflow.id}>
                      {workflow.name}
                      {workflow.name === autoTargetWorkflowName ? ' · current' : ''}
                    </option>
                  ))}
                  {!targetWorkflowValue && (
                    <option value="" disabled>
                      Use the workflow selected above{selectedWorkflow ? ` (${selectedWorkflow.name})` : ''}
                    </option>
                  )}
                </select>
                <div
                  className="mono"
                  style={{ fontSize: 10.5, color: 'var(--text-3)', marginTop: 6, overflowWrap: 'anywhere' }}
                >
                  {form.workflowId === AUTO_WORKFLOW_ID
                    ? `Will use: ${autoTargetWorkflowName}`
                    : selectedWorkflow
                      ? `Using: ${selectedWorkflow.name}`
                      : 'No workflow selected'}
                </div>
              </div>
            </div>
          )}

          {/* ===================== DEPENDENCIES ===================== */}
          {form.targetKind === 'repository' && (
            <>
              <Label>
                3 · DEPENDENCIES{' '}
                <span style={{ textTransform: 'none', letterSpacing: 0, color: 'var(--text-3)' }}>
                  · optional · scanned alongside the target
                </span>
              </Label>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8, marginBottom: 10 }}>
                {form.dependencies.map((dep, i) => (
                  <div
                    key={i}
                    style={{
                      border: '1px solid var(--border)',
                      borderRadius: 11,
                      background: 'var(--surface-2)',
                      padding: 14,
                    }}
                  >
                    <div
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'space-between',
                        marginBottom: 12,
                      }}
                    >
                      <Pills
                        small
                        value={dep.kind || 'remote'}
                        onChange={(kind) => updateDep(i, { kind, repo_full: '', commit_sha: '' })}
                        options={[
                          ['remote', 'Remote'],
                          ['local', 'Local'],
                        ]}
                        noMargin
                      />
                      <button
                        type="button"
                        onClick={() => removeDep(i)}
                        aria-label={`Remove dependency ${i + 1}`}
                        style={{
                          color: 'var(--text-3)',
                          fontSize: 18,
                          cursor: 'pointer',
                          lineHeight: 1,
                          border: 0,
                          background: 'transparent',
                          padding: 4,
                        }}
                      >
                        ×
                      </button>
                    </div>
                    {(dep.kind || 'remote') === 'remote' ? (
                      <div
                        className="create-scan-two-column"
                        style={{ display: 'grid', gridTemplateColumns: '2fr 1fr', gap: 10 }}
                      >
                        <Field label="dependency repository" small>
                          <Input
                            value={dep.repo_full || ''}
                            onChange={(e) => updateDep(i, { repo_full: e.target.value })}
                            onBlur={() => updateDep(i, { repo_full: formatRemoteRepoInput(dep.repo_full) })}
                            onKeyDown={(e) => addDepOnEnter(e, dep)}
                            placeholder="org/lib"
                            mono
                            small
                            style={{
                              borderColor:
                                dep.repo_full && !isValidRemoteRepo(dep.repo_full) ? 'var(--fail)' : 'var(--border)',
                            }}
                          />
                          {dep.repo_full && !isValidRemoteRepo(dep.repo_full) && (
                            <FieldError>Use owner/repo or a GitHub URL.</FieldError>
                          )}
                        </Field>
                        <Field label="commit_sha" small>
                          <Input
                            value={dep.commit_sha || ''}
                            onChange={(e) => updateDep(i, { commit_sha: e.target.value })}
                            onKeyDown={(e) => addDepOnEnter(e, dep)}
                            placeholder="HEAD"
                            mono
                            small
                          />
                        </Field>
                      </div>
                    ) : (
                      <div>
                        <Field label="local repository" small>
                          <SearchSelect
                            height={36}
                            items={localItems}
                            value={dep.repo_full || ''}
                            onChange={(name) => updateDep(i, { repo_full: name, commit_sha: null })}
                            placeholder="Search local repos…"
                            emptyText="No local repos found."
                            renderTrigger={(r) => (
                              <span style={{ display: 'flex', alignItems: 'center', gap: 9, minWidth: 0 }}>
                                <span
                                  className="mono"
                                  style={{ fontSize: 12.5, color: r ? 'var(--text)' : 'var(--text-3)' }}
                                >
                                  {r?.name || 'Select a local repository'}
                                </span>
                                {r && (
                                  <span className="mono" style={{ fontSize: 10.5, color: 'var(--text-3)' }}>
                                    {localMeta(r)}
                                  </span>
                                )}
                              </span>
                            )}
                            renderItem={(r) => (
                              <div style={{ minWidth: 0 }}>
                                <div className="mono" style={{ fontWeight: 600, fontSize: 12 }}>
                                  {r.name}
                                </div>
                                <div className="mono" style={{ fontSize: 10, color: 'var(--text-3)', marginTop: 2 }}>
                                  {r.path} · {localMeta(r)}
                                </div>
                              </div>
                            )}
                            filter={(r, q) => r.name.toLowerCase().includes(q)}
                          />
                        </Field>
                        <div style={{ marginTop: 5, fontSize: 10.5, lineHeight: 1.45, color: 'var(--text-3)' }}>
                          Snapshotted once with the target when the scan starts. A new scan captures later changes.
                        </div>
                      </div>
                    )}
                  </div>
                ))}
                {form.dependencies.length === 0 && (
                  <div style={{ fontSize: 12.5, color: 'var(--text-3)', padding: '2px 2px 4px' }}>
                    No dependencies added.
                  </div>
                )}
              </div>

              <button
                type="button"
                onClick={addDep}
                style={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: 7,
                  height: 36,
                  padding: '0 15px',
                  border: '1px dashed var(--border)',
                  borderRadius: 9,
                  fontSize: 12.5,
                  color: 'var(--text-2)',
                  cursor: 'pointer',
                  marginBottom: 28,
                  background: 'transparent',
                  font: 'inherit',
                }}
              >
                + add dependency
              </button>
            </>
          )}

          {/* ===================== CONFIGURATION ===================== */}
          <Label>4 · CONFIGURATION</Label>
          <div style={{ marginBottom: 28 }}>
            {selectedWorkflow?.name.startsWith('pah-full-audit') && (
              <div className="mono" style={{ fontSize: 11, color: 'var(--text-3)', marginBottom: 8 }}>
                PAH runs up to 3 discovery passes by default. Set <code>pah_loop_passes</code> in this JSON to 1, 2, or
                3.
              </div>
            )}
            <textarea
              value={form.configuration}
              onChange={(e) => set({ configuration: e.target.value })}
              spellCheck={false}
              className="mono"
              style={{
                width: '100%',
                height: 88,
                padding: 12,
                border: '1px solid var(--border)',
                borderRadius: 8,
                background: 'var(--code-bg)',
                color: 'var(--text)',
                fontSize: 12,
                lineHeight: 1.6,
                outline: 'none',
                resize: 'vertical',
              }}
            />
            <div style={{ marginTop: 12, maxWidth: 280 }}>
              <Field label="maximum model jobs · optional">
                <Input
                  value={form.jobLimit}
                  onChange={(e) => set({ jobLimit: e.target.value })}
                  type="number"
                  min="1"
                  max="1000000"
                  step="1"
                  placeholder="unlimited"
                  mono
                  style={{ borderColor: jobLimitValid ? 'var(--border)' : 'var(--fail)' }}
                />
                <div style={{ fontSize: 11, lineHeight: 1.45, color: 'var(--text-3)', marginTop: 6 }}>
                  Exact cap across workflow and post-processing jobs. Internal retries do not consume extra jobs.
                </div>
                {!jobLimitValid && <FieldError>Enter a whole number from 1 to 1,000,000.</FieldError>}
              </Field>
            </div>
          </div>

          {/* ===================== SCRIPT INPUTS ===================== */}
          {expectedExtra.length > 0 && <Label>5 · Script inputs</Label>}
          {expectedExtra.length > 0 && (
            <div style={{ marginBottom: 28 }}>
              <div style={{ fontSize: 12.5, color: 'var(--text-2)', margin: '-4px 0 12px' }}>
                These scripts need information the scan cannot infer. Program policy should include its source and date.
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr', gap: 12 }}>
                {expectedExtra.map((k) => (
                  <Field key={k} label={`extra.${k}`}>
                    <textarea
                      value={form.extra[k] || ''}
                      onChange={(e) => setExtra(k, e.target.value)}
                      placeholder={
                        k === 'pah_program_context'
                          ? 'Program policy: name, URL, date, scope, exclusions and payout rules'
                          : 'Required by the selected script'
                      }
                      spellCheck={false}
                      className="mono"
                      style={{
                        width: '100%',
                        minHeight: 90,
                        padding: 12,
                        border: '1px solid var(--border)',
                        borderRadius: 8,
                        background: 'var(--code-bg)',
                        color: 'var(--text)',
                        fontSize: 12,
                        lineHeight: 1.6,
                        outline: 'none',
                        resize: 'vertical',
                        borderColor: form.extra[k] && form.extra[k].trim() ? 'var(--border)' : 'var(--fail)',
                      }}
                    />
                  </Field>
                ))}
              </div>
            </div>
          )}

          {/* ===================== MODEL & HARNESS ===================== */}
          <Label>6 · MODEL &amp; HARNESS</Label>
          <div style={{ marginBottom: 28 }}>
            <ModelConfiguration
              value={form}
              onChange={(configuration) => {
                setDirty(true);
                setForm((current) => ({ ...current, ...configuration }));
              }}
              providers={modelProviders}
              catalog={refData.modelCatalog}
              catalogError={modelCatalogError}
            />
          </div>

          {/* ===================== AGENT SKILLS ===================== */}
          <Label>
            7 · AGENT SKILLS{' '}
            <span style={{ textTransform: 'none', letterSpacing: 0, color: 'var(--text-3)' }}>· optional</span>
          </Label>
          <SelectionControls
            label="Agent skills"
            selectedCount={selectedAgentSkillCount}
            totalCount={agentSkills.length}
            onSelectAll={() => setAllAgentSkills(true)}
            onClearAll={() => setAllAgentSkills(false)}
          />
          <div
            style={{
              border: '1px solid var(--border)',
              borderRadius: 10,
              background: 'var(--surface)',
              overflowY: 'auto',
              maxHeight: 360,
              marginBottom: 8,
            }}
          >
            {agentSkillPages.pageItems.map((skill) => {
              const active = form.agentSkillIds.includes(skill.id);
              return (
                <div
                  key={skill.id}
                  style={{
                    display: 'flex',
                    alignItems: 'flex-start',
                    borderBottom: '1px solid var(--border-2)',
                    background: active ? 'var(--accent-subtle)' : 'transparent',
                  }}
                >
                  <button
                    type="button"
                    onClick={() => toggleAgentSkill(skill.id)}
                    aria-pressed={active}
                    style={{
                      display: 'flex',
                      alignItems: 'flex-start',
                      gap: 11,
                      padding: '11px 13px',
                      cursor: 'pointer',
                      border: 0,
                      background: 'transparent',
                      color: 'inherit',
                      flex: 1,
                      minWidth: 0,
                      font: 'inherit',
                      textAlign: 'left',
                    }}
                  >
                    <span
                      className="mono"
                      style={{
                        width: 18,
                        height: 18,
                        borderRadius: 5,
                        border: `1px solid ${active ? 'var(--accent)' : 'var(--border)'}`,
                        background: active ? 'var(--accent)' : 'var(--surface)',
                        color: 'var(--accent-fg)',
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'center',
                        fontSize: 12,
                        flex: 'none',
                        marginTop: 1,
                      }}
                    >
                      {active ? '✓' : ''}
                    </span>
                    <div style={{ minWidth: 0, flex: 1 }}>
                      <div className="mono" style={{ fontWeight: 600, fontSize: 13 }}>
                        {skill.name}
                      </div>
                      <div style={{ fontSize: 12, color: 'var(--text-2)', marginTop: 3 }}>{skill.description}</div>
                      <div
                        className="mono"
                        style={{
                          fontSize: 10.5,
                          color: 'var(--text-3)',
                          marginTop: 4,
                          overflow: 'hidden',
                          textOverflow: 'ellipsis',
                          whiteSpace: 'nowrap',
                        }}
                      >
                        {[skill.slug, skill.licenseSpdx].filter(Boolean).join(' · ')}
                      </div>
                      <ResourceProvenance resource={skill} />
                    </div>
                  </button>
                  {skill.sourceUrl && (
                    <a
                      href={skill.sourceUrl}
                      target="_blank"
                      rel="noreferrer"
                      style={{
                        display: 'inline-flex',
                        alignItems: 'center',
                        height: 21,
                        padding: '0 8px',
                        margin: '11px 13px 0 0',
                        borderRadius: 6,
                        border: '1px solid var(--accent)',
                        background: 'var(--accent-subtle)',
                        color: 'var(--accent)',
                        fontWeight: 700,
                        fontSize: 10.5,
                        textDecoration: 'none',
                        cursor: 'pointer',
                        flex: 'none',
                      }}
                    >
                      source
                    </a>
                  )}
                </div>
              );
            })}
            {agentSkills.length === 0 && (
              <div style={{ fontSize: 12.5, color: 'var(--text-3)', padding: 13 }}>No agent skills defined.</div>
            )}
          </div>
          <Pagination {...agentSkillPages} itemLabel="skills" compact />
          <div className="mono" style={{ fontSize: 11, color: 'var(--text-3)', marginBottom: 28 }}>
            {form.agentSkillIds.length} selected. Selected skills are installed into each executor agent for this scan.
          </div>

          {/* ===================== POST-SCRIPT ===================== */}
          <Label>8 · POST-SCRIPTS</Label>
          <SelectionControls
            label="Post-scripts"
            selectedCount={selectedPostScriptCount}
            totalCount={postScripts.length}
            onSelectAll={() => setAllPostScripts(true)}
            onClearAll={() => setAllPostScripts(false)}
          />
          <div
            style={{
              border: '1px solid var(--border)',
              borderRadius: 10,
              background: 'var(--surface)',
              overflowY: 'auto',
              maxHeight: 360,
            }}
          >
            {postScriptPages.pageItems.map((p) => {
              const active = selectedPostScriptIds.includes(p.id);
              return (
                <button
                  type="button"
                  key={p.id}
                  onClick={() => togglePostScript(p.id)}
                  aria-pressed={active}
                  style={{
                    display: 'flex',
                    alignItems: 'flex-start',
                    gap: 11,
                    padding: '11px 13px',
                    cursor: 'pointer',
                    borderBottom: '1px solid var(--border-2)',
                    borderTop: 0,
                    borderLeft: 0,
                    borderRight: 0,
                    background: active ? 'var(--accent-subtle)' : 'transparent',
                    width: '100%',
                    color: 'inherit',
                    font: 'inherit',
                    textAlign: 'left',
                  }}
                >
                  <span
                    className="mono"
                    style={{
                      width: 18,
                      height: 18,
                      borderRadius: 5,
                      border: `1px solid ${active ? 'var(--accent)' : 'var(--border)'}`,
                      background: active ? 'var(--accent)' : 'var(--surface)',
                      color: 'var(--accent-fg)',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'center',
                      fontSize: 12,
                      flex: 'none',
                      marginTop: 1,
                    }}
                  >
                    {active ? '✓' : ''}
                  </span>
                  <div style={{ minWidth: 0, flex: 1 }}>
                    <div className="mono" style={{ fontWeight: 600, fontSize: 13 }}>
                      {p.name}
                    </div>
                    <div style={{ fontSize: 12, color: 'var(--text-2)', marginTop: 3 }}>{p.description}</div>
                    {(p.keys || []).length > 0 && (
                      <div
                        className="mono"
                        style={{
                          fontSize: 10.5,
                          color: 'var(--text-3)',
                          marginTop: 4,
                          whiteSpace: 'nowrap',
                          overflow: 'hidden',
                          textOverflow: 'ellipsis',
                        }}
                      >
                        {p.keys.join(' · ')}
                      </div>
                    )}
                    <ResourceProvenance resource={p} />
                  </div>
                </button>
              );
            })}
          </div>
          <Pagination {...postScriptPages} itemLabel="post-scripts" compact />
          <div className="mono" style={{ fontSize: 11, color: 'var(--text-3)', marginTop: 7 }}>
            {selectedPostScriptIds.length} selected. At least one post-script is required. The first selected script is
            stored as the scan primary; all selected scripts run after ranking.
          </div>

          {/* ===================== SEVERITY RANKER ===================== */}
          <Label style={{ marginTop: 28 }}>9 · SEVERITY RANKER</Label>
          <div style={{ fontSize: 12.5, color: 'var(--text-2)', marginBottom: 12 }}>
            Pick any number of rankers — their rules are concatenated, then your scan-specific rules are appended.
          </div>
          <SelectionControls
            label="Severity rankers"
            selectedCount={selectedRankerCount}
            totalCount={severityRankers.length}
            onSelectAll={() => setAllRankers(true)}
            onClearAll={() => setAllRankers(false)}
          />
          <div
            className="create-scan-ranker-grid"
            style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10, marginBottom: 16 }}
          >
            {rankerPages.pageItems.map((r) => {
              const on = form.rankerIds.includes(r.id);
              const order = on ? form.rankerIds.indexOf(r.id) + 1 : '';
              return (
                <button
                  type="button"
                  key={r.id}
                  onClick={() => toggleScanRanker(r.id)}
                  aria-pressed={on}
                  style={{
                    border: `1.5px solid ${on ? 'var(--accent)' : 'var(--border)'}`,
                    background: on ? 'var(--accent-subtle)' : 'var(--surface)',
                    borderRadius: 10,
                    padding: '13px 14px',
                    cursor: 'pointer',
                    display: 'flex',
                    gap: 11,
                    alignItems: 'flex-start',
                    width: '100%',
                    color: 'inherit',
                    font: 'inherit',
                    textAlign: 'left',
                  }}
                >
                  <span
                    className="mono"
                    style={{
                      width: 20,
                      height: 20,
                      borderRadius: 6,
                      border: `1.5px solid ${on ? 'var(--accent)' : 'var(--border)'}`,
                      background: on ? 'var(--accent)' : 'transparent',
                      color: on ? 'var(--accent-fg)' : 'var(--text-3)',
                      flex: 'none',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'center',
                      fontSize: 10.5,
                      fontWeight: 600,
                      marginTop: 1,
                    }}
                  >
                    {order}
                  </span>
                  <div style={{ minWidth: 0 }}>
                    <div className="mono" style={{ fontWeight: 600, fontSize: 13 }}>
                      {r.name}
                      {r.isDefault ? (
                        <span style={{ color: 'var(--accent)', fontSize: 10.5, marginLeft: 7 }}>default</span>
                      ) : null}
                    </div>
                    <div style={{ fontSize: 11.5, color: 'var(--text-2)', marginTop: 3, lineHeight: 1.45 }}>
                      {r.description}
                    </div>
                    <ResourceProvenance resource={r} />
                  </div>
                </button>
              );
            })}
            {severityRankers.length === 0 && (
              <div style={{ fontSize: 12.5, color: 'var(--text-3)', padding: '2px 0' }}>
                No saved rankers — add scan-specific rules below, or create one under Severity rankers.
              </div>
            )}
          </div>
          <Pagination {...rankerPages} itemLabel="rankers" compact style={{ marginBottom: 16 }} />

          <div className="mono" style={{ fontSize: 11.5, color: 'var(--text-2)', marginBottom: 5 }}>
            scan-specific rules <span style={{ color: 'var(--text-3)' }}>· optional · markdown</span>
          </div>
          <textarea
            value={form.rankerExtra}
            onChange={(e) => set({ rankerExtra: e.target.value })}
            spellCheck={false}
            placeholder="e.g. Treat anything reachable from the public checkout flow as at least High."
            className="mono"
            style={{
              width: '100%',
              height: 84,
              padding: 12,
              border: '1px solid var(--border)',
              borderRadius: 8,
              background: 'var(--code-bg)',
              color: 'var(--text)',
              fontSize: 12,
              lineHeight: 1.6,
              outline: 'none',
              resize: 'vertical',
            }}
          />

          <div
            style={{
              marginTop: 12,
              border: '1px solid var(--border)',
              borderRadius: 9,
              background: 'var(--surface)',
              overflow: 'hidden',
            }}
          >
            <button
              type="button"
              onClick={() => setRankerPreviewOpen((o) => !o)}
              aria-expanded={rankerPreviewOpen}
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                padding: '11px 14px',
                cursor: 'pointer',
                width: '100%',
                border: 0,
                background: 'transparent',
                color: 'inherit',
                font: 'inherit',
                textAlign: 'left',
              }}
            >
              <span style={{ display: 'flex', alignItems: 'center', gap: 9, fontSize: 12.5, color: 'var(--text)' }}>
                <span style={{ color: 'var(--text-3)', fontSize: 10 }}>{rankerPreviewOpen ? '▾' : '▸'}</span>
                Combined ruleset{' '}
                <span className="mono" style={{ fontSize: 10.5, color: 'var(--text-3)' }}>
                  severity_ranker
                </span>
              </span>
              <span className="mono" style={{ fontSize: 10.5, color: 'var(--text-3)' }}>
                {form.rankerIds.length} ranker{form.rankerIds.length === 1 ? '' : 's'}
                {form.rankerExtra.trim() ? ' + custom rules' : ''} ·{' '}
                {combinedRanker.length ? `${combinedRanker.length} chars` : 'empty'}
              </span>
            </button>
            {rankerPreviewOpen && (
              <div
                style={{
                  borderTop: '1px solid var(--border-2)',
                  padding: '16px 18px',
                  background: 'var(--bg)',
                  maxHeight: 300,
                  overflowY: 'auto',
                }}
              >
                {combinedRanker.trim() ? (
                  <Markdown source={combinedRanker} />
                ) : (
                  <div style={{ fontSize: 13, color: 'var(--text-3)' }}>
                    No rules selected yet. Add a ranker or scan-specific rules.
                  </div>
                )}
              </div>
            )}
          </div>

          {serverErrors.length > 0 && (
            <div style={{ marginTop: 18, color: 'var(--fail)', fontSize: 12.5 }}>{serverErrors.join(' · ')}</div>
          )}
        </div>
      </div>

      {pendingScan && (
        <ScanLaunchDialog saving={saving} onClose={() => setPendingScan(null)} onChoose={chooseLaunchPolicy} />
      )}

      <div
        className="create-scan-footer"
        style={{
          flex: 'none',
          borderTop: '1px solid var(--border)',
          background: 'var(--bg)',
          padding: '13px 32px',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'flex-end',
        }}
      >
        <button
          type="button"
          className="create-scan-submit"
          onClick={create}
          disabled={!canCreate}
          style={{
            height: 36,
            padding: '0 20px',
            display: 'flex',
            alignItems: 'center',
            borderRadius: 9,
            fontSize: 13.5,
            fontWeight: 500,
            cursor: canCreate ? 'pointer' : 'default',
            border: 0,
            background: canCreate ? 'var(--accent)' : 'var(--surface-2)',
            color: canCreate ? 'var(--accent-fg)' : 'var(--text-3)',
          }}
        >
          {saving ? 'Creating…' : canCreate ? 'Create scan' : blockedLabel}
        </button>
      </div>
    </div>
  );
}

// ---- small building blocks ----
export function ScanLaunchDialog({ saving = false, onClose, onChoose }) {
  const dialogRef = useModalDialog(onClose);

  return (
    <div
      role="presentation"
      onMouseDown={() => !saving && onClose()}
      style={{
        position: 'fixed',
        inset: 0,
        zIndex: 60,
        background: 'rgba(0,0,0,.32)',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        padding: 20,
      }}
    >
      <div
        ref={dialogRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby="scan-launch-title"
        tabIndex={-1}
        onMouseDown={(event) => event.stopPropagation()}
        style={{
          width: 500,
          maxWidth: '100%',
          padding: 22,
          background: 'var(--surface)',
          border: '1px solid var(--border)',
          borderRadius: 10,
          boxShadow: '0 18px 50px rgba(0,0,0,.28)',
        }}
      >
        <div id="scan-launch-title" style={{ fontSize: 17, fontWeight: 600 }}>
          Concurrent scan capacity is full
        </div>
        <div style={{ marginTop: 8, color: 'var(--text-2)', fontSize: 13.5, lineHeight: 1.55 }}>
          Keep this scan pending for the next available concurrent slot, or queue it to wait until the active pool is
          empty.
        </div>
        <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 9, marginTop: 22 }}>
          <Button variant="ghost" disabled={saving} onClick={() => onChoose('queue')}>
            Queue behind active scans
          </Button>
          <Button data-autofocus disabled={saving} onClick={() => onChoose('immediate')}>
            {saving ? 'Creating…' : 'Join concurrent pool'}
          </Button>
        </div>
      </div>
    </div>
  );
}

function Label({ children, style }) {
  return (
    <div
      className="mono"
      style={{ fontSize: 10, letterSpacing: '0.07em', color: 'var(--text-3)', marginBottom: 10, ...style }}
    >
      {children}
    </div>
  );
}
function Field({ label, children, small }) {
  return (
    <div>
      <div className="mono" style={{ fontSize: small ? 11 : 11.5, color: 'var(--text-2)', marginBottom: 5 }}>
        {label}
      </div>
      {children}
    </div>
  );
}
function FieldError({ children }) {
  return (
    <div className="mono" style={{ fontSize: 10.5, color: 'var(--fail)', marginTop: 5 }}>
      {children}
    </div>
  );
}
function Input({ mono, small, style, ...props }) {
  return (
    <input
      {...props}
      spellCheck={false}
      className={mono ? 'mono' : undefined}
      style={{
        width: '100%',
        height: small ? 36 : 38,
        padding: '0 12px',
        border: '1px solid var(--border)',
        borderRadius: small ? 7 : 8,
        background: 'var(--surface)',
        color: 'var(--text)',
        fontSize: small ? 12.5 : 13,
        outline: 'none',
        ...style,
      }}
    />
  );
}
function Pills({ value, onChange, options, small, noMargin }) {
  return (
    <div
      style={{
        display: 'inline-flex',
        background: small ? 'var(--bg)' : 'var(--surface-2)',
        border: small ? '1px solid var(--border)' : 'none',
        borderRadius: small ? 8 : 9,
        padding: 3,
        marginBottom: noMargin ? 0 : 14,
      }}
    >
      {options.map(([val, label]) => {
        const active = value === val;
        return (
          <button
            type="button"
            key={val}
            onClick={() => onChange(val)}
            aria-pressed={active}
            style={{
              fontSize: small ? 12 : 12.5,
              padding: small ? '5px 12px' : '6px 14px',
              borderRadius: small ? 6 : 7,
              border: 0,
              cursor: 'pointer',
              background: active ? 'var(--surface)' : 'transparent',
              color: active ? 'var(--text)' : 'var(--text-2)',
              boxShadow: active ? 'var(--shadow)' : 'none',
              font: 'inherit',
            }}
          >
            {label}
          </button>
        );
      })}
    </div>
  );
}
