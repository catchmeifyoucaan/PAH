import { snapshotAssessmentResources, validateEvaluationGateOrder } from '../lib/pahAssessment.js';
import { Router } from 'express';
import { mkdir, rm, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { prisma } from '../db.js';
import {
  validateScan,
  validateScanJobLimit,
  validateProspectiveScanRuntimeSettings,
  normalizeAuthProfiles,
  ValidationError,
} from '../lib/validation.js';
import { assembleScans, assembleScan } from '../lib/repo.js';
import { serializeTargetSpec, serializeVulnerability } from '../lib/serialize.js';
import { loadReviewExport } from '../lib/reviewExport.js';
import { SCAN_STATUSES, WEB_TARGET_KINDS, extractExtraKeys } from '../lib/constants.js';
import { ensureWebWorkflow } from '../lib/webWorkflows.js';
import { normalizeScopePolicy, scopeSummary } from '../lib/webScope.js';
import { writePrivateJson } from '../lib/privateFiles.js';
import { localRepoNames } from '../lib/localRepos.js';
import { assertModelSelectionAvailable } from '../lib/modelSelection.js';
import { lockWorkflowForScan } from '../lib/workflowLocks.js';
import { lockPostScriptForScan } from '../lib/postScriptLocks.js';
import { lockAgentSkillForScan } from '../lib/agentSkillLocks.js';
import { lockScanForMutation } from '../lib/scanLocks.js';
import { autoPromoteAllPending } from '../lib/pahAutoPromote.js';
import { serializeEvidenceArtifact } from '../lib/webEvidence.js';
import { BOX_SCOPE_GATE } from '../lib/boxMcp.js';
import { getDefaultWebAuthProfile } from '../lib/webAuthDefaults.js';
import {
  resourceSupportsScanSelection,
  resourceSupportsTarget,
  targetProfileForScan,
  workflowSupportsScanSelection,
} from '../lib/targetProfiles.js';
import { DEFAULT_SEVERITY_RANKER_NAMES } from '../lib/defaultSeverityRankers.js';
import { WEB2_DEFAULT_POST_SCRIPT_PREFIX } from '../lib/web2Resources.js';
import { readRuntimeSettings } from '../lib/runtimeSettings.js';

const router = Router();
const DELETABLE_SCAN_STATUSES = new Set(['completed', 'stopped', 'failed', 'paused']);
export const ACTIVE_SCAN_STATUSES = ['prewarming_cache', 'running', 'post_processing'];
export const SCAN_LAUNCH_POLICIES = ['immediate', 'queue'];
export const DEFAULT_SCAN_PAGE_SIZE = 6;
export const MAX_SCAN_PAGE_SIZE = 100;
const WEB_SCAN_LEASE_STALE_MS = 45_000;
const WEB_SCAN_STOP_WAIT_MS = 50_000;
const WEB_SCAN_STOP_POLL_MS = 250;
export const SCAN_LIST_ORDER = Object.freeze([{ updatedAt: 'desc' }, { id: 'desc' }]);
const USER_STATUS_TRANSITIONS = Object.freeze({
  queued: new Set(['stopped']),
  pending: new Set(['stopped']),
  prewarming_cache: new Set(['paused', 'stopped']),
  running: new Set(['paused', 'stopped']),
  rate_limited: new Set(['stopped']),
  paused: new Set(['pending', 'stopped']),
  post_processing: new Set(['paused', 'stopped']),
  completed: new Set(),
  stopped: new Set(['pending']),
  failed: new Set(['pending']),
});

function paginationInteger(value) {
  if (Array.isArray(value) || typeof value === 'object' || !/^\d+$/.test(String(value ?? ''))) return null;
  const number = Number(value);
  return Number.isSafeInteger(number) && number > 0 ? number : null;
}

export function scanListPagination(query = {}) {
  const enabled = query.page !== undefined || query.pageSize !== undefined;
  if (!enabled) return null;

  const page = query.page === undefined ? 1 : paginationInteger(query.page);
  const pageSize = query.pageSize === undefined ? DEFAULT_SCAN_PAGE_SIZE : paginationInteger(query.pageSize);
  const errors = [];
  if (page === null) errors.push({ field: 'page', message: 'Page must be a positive integer.' });
  if (pageSize === null || pageSize > MAX_SCAN_PAGE_SIZE) {
    errors.push({ field: 'pageSize', message: `Page size must be between 1 and ${MAX_SCAN_PAGE_SIZE}.` });
  }
  if (errors.length) throw new ValidationError(errors);

  return { page, pageSize, skip: (page - 1) * pageSize };
}

function invalidScanTransition(current, requested) {
  const error = new Error(`Cannot change a ${current} scan to ${requested}.`);
  error.status = 409;
  return error;
}

function webScanStopSignalPath(scanId) {
  const dataRoot = process.env.OPEN_KRITT_ENGINE_DATA_DIR;
  if (!dataRoot) return null;
  return path.join(path.resolve(dataRoot), 'scan-controls', String(scanId), 'stop');
}

async function publishWebScanStopSignal(scanId, status) {
  const signalPath = webScanStopSignalPath(scanId);
  if (!signalPath) return false;
  if (status !== 'paused' && status !== 'stopped') return true;
  await mkdir(path.dirname(signalPath), { recursive: true, mode: 0o700 });
  await writeFile(signalPath, `${status}\n`, { mode: 0o600 });
  return true;
}

async function freshWebScanLeaseCount(scanId) {
  return prisma.webScanExecutionLease.count({
    where: {
      scanId: BigInt(scanId),
      heartbeatAt: { gt: new Date(Date.now() - WEB_SCAN_LEASE_STALE_MS) },
    },
  });
}

async function waitForWebScanLeasesToClear(scanId) {
  const deadline = Date.now() + WEB_SCAN_STOP_WAIT_MS;
  let active = await freshWebScanLeaseCount(scanId);
  while (active > 0 && Date.now() < deadline) {
    await new Promise((resolve) => setTimeout(resolve, WEB_SCAN_STOP_POLL_MS));
    active = await freshWebScanLeaseCount(scanId);
  }
  return active;
}

async function markWebScanWorkersDrained(scanId, status) {
  await prisma.$transaction(async (tx) => {
    const campaign = await tx.webCampaign.findUnique({ where: { scanId: BigInt(scanId) } });
    if (!campaign) return;
    const agentState =
      campaign.agentState && typeof campaign.agentState === 'object' && !Array.isArray(campaign.agentState)
        ? campaign.agentState
        : {};
    const targetProfile =
      campaign.targetProfile && typeof campaign.targetProfile === 'object' && !Array.isArray(campaign.targetProfile)
        ? campaign.targetProfile
        : {};
    const reconRun =
      targetProfile.recon_run && typeof targetProfile.recon_run === 'object' ? targetProfile.recon_run : null;
    const now = new Date().toISOString();
    await tx.webCampaign.update({
      where: { scanId: BigInt(scanId) },
      data: {
        agentState: { ...agentState, status, stop_completed_at: now },
        ...(reconRun && ['running', 'cancel_requested'].includes(reconRun.state)
          ? {
              targetProfile: {
                ...targetProfile,
                recon_run: {
                  ...reconRun,
                  state: status,
                  retryable: false,
                  next_retry_at: null,
                  updated_at: now,
                  completed_at: now,
                },
              },
            }
          : {}),
      },
    });
  });
}

export function scanLaunchDecision(body, activeScanCount, maxConcurrentScans = 1) {
  const hasCamelCase = Object.prototype.hasOwnProperty.call(body || {}, 'launchPolicy');
  const hasSnakeCase = Object.prototype.hasOwnProperty.call(body || {}, 'launch_policy');
  const launchPolicy = hasCamelCase ? body.launchPolicy : hasSnakeCase ? body.launch_policy : undefined;

  if (launchPolicy === undefined) {
    return activeScanCount >= Math.max(1, Number(maxConcurrentScans) || 1)
      ? { kind: 'choice-required' }
      : { kind: 'ready', status: 'pending' };
  }
  if (!SCAN_LAUNCH_POLICIES.includes(launchPolicy)) {
    throw new ValidationError([
      {
        field: 'launchPolicy',
        message: `Launch policy must be one of: ${SCAN_LAUNCH_POLICIES.join(', ')}.`,
      },
    ]);
  }
  return { kind: 'ready', status: launchPolicy === 'queue' ? 'queued' : 'pending' };
}

export async function deleteScanOwnedData(tx, scanId) {
  const vulnerabilities = await tx.vulnerability.findMany({
    where: { scanId },
    select: { id: true },
  });
  const vulnerabilityIds = vulnerabilities.map((vulnerability) => vulnerability.id);

  await tx.triage.deleteMany({ where: { vulnerabilityId: { in: vulnerabilityIds } } });
  await tx.vulnerabilityEnrichment.deleteMany({ where: { scanId } });
  await tx.stepMetadata.deleteMany({ where: { scanId } });
  await tx.postProcessMetadata.deleteMany({ where: { scanId } });
  await tx.vulnerability.deleteMany({ where: { scanId } });
  await tx.stepResult.deleteMany({ where: { scanId } });
  await tx.scan.delete({ where: { id: scanId } });
}

export async function lockScanConfigurationResources(tx, { workflowId, postScriptIds, agentSkillIds }) {
  await lockWorkflowForScan(tx, workflowId);
  for (const postScriptId of [...postScriptIds].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))) {
    await lockPostScriptForScan(tx, postScriptId);
  }
  for (const agentSkillId of [...agentSkillIds].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))) {
    await lockAgentSkillForScan(tx, agentSkillId);
  }
}

export function requiredScanExtraKeys(workflow, workflowSteps = [], postScripts = []) {
  const declared = Array.isArray(workflow?.extra) ? workflow.extra : [];
  const workflowPromptKeys = workflowSteps.flatMap((step) => extractExtraKeys(step?.content));
  const postScriptPromptKeys = postScripts.flatMap((postScript) => extractExtraKeys(postScript?.content));
  return [...new Set([...declared, ...workflowPromptKeys, ...postScriptPromptKeys])];
}

export async function validateScanRuntimeUpdate(body, current, { assertAvailable } = {}) {
  const runtime = validateProspectiveScanRuntimeSettings(body, current);
  if (!runtime.selection) return {};
  if (typeof assertAvailable !== 'function') {
    throw new TypeError('Runtime model availability validation requires a transaction-aware checker.');
  }
  await assertAvailable(runtime.selection);
  return {
    model: runtime.selection.model,
    modelProvider: runtime.selection.modelProvider,
    harness: runtime.selection.harness,
    thinkingEffort: runtime.selection.thinkingEffort,
  };
}

function transactionModelAvailabilityChecker(tx, options = {}) {
  return (selection) =>
    assertModelSelectionAvailable(selection, {
      ...options,
      getCatalog: (provider) => tx.modelCatalog.findUnique({ where: { provider } }),
    });
}

export async function patchScanIfPresent(tx, scanId, body, { assertAvailable, availabilityOptions } = {}) {
  await lockScanForMutation(tx, scanId);
  const existing = await tx.scan.findUnique({ where: { id: scanId } });
  if (!existing) return { kind: 'not-found' };

  const data = {};
  if (
    Object.prototype.hasOwnProperty.call(body, 'jobLimit') ||
    Object.prototype.hasOwnProperty.call(body, 'job_limit')
  ) {
    data.jobLimit = validateScanJobLimit(body.jobLimit ?? body.job_limit);
  }
  if (Object.prototype.hasOwnProperty.call(body, 'status')) {
    const status = body.status;
    if (!status || !SCAN_STATUSES.includes(status)) {
      throw new ValidationError([{ field: 'status', message: `Status must be one of: ${SCAN_STATUSES.join(', ')}.` }]);
    }
    if (status !== existing.status && !USER_STATUS_TRANSITIONS[existing.status]?.has(status)) {
      throw invalidScanTransition(existing.status, status);
    }
    data.status = status;
    if (status === 'pending' && existing.status !== 'pending') {
      data.reasoning = null;
      data.lastResumedAt = new Date();
    }
    const isLiveWebScan = existing.targetKind && WEB_TARGET_KINDS.includes(existing.targetKind);
    if (isLiveWebScan && (status === 'paused' || status === 'stopped')) {
      const campaign = await tx.webCampaign.findUnique({ where: { scanId } });
      if (campaign && campaign.state !== 'completed') {
        const targetProfile =
          campaign.targetProfile && typeof campaign.targetProfile === 'object' && !Array.isArray(campaign.targetProfile)
            ? campaign.targetProfile
            : {};
        const reconRun =
          targetProfile.recon_run && typeof targetProfile.recon_run === 'object' ? targetProfile.recon_run : null;
        const agentState =
          campaign.agentState && typeof campaign.agentState === 'object' && !Array.isArray(campaign.agentState)
            ? campaign.agentState
            : {};
        const now = new Date().toISOString();
        const updatedTargetProfile =
          reconRun?.state === 'running'
            ? { ...targetProfile, recon_run: { ...reconRun, state: 'cancel_requested', cancel_requested_at: now } }
            : targetProfile;
        await tx.webCampaign.update({
          where: { scanId },
          data: {
            state: status,
            phase: status,
            stopReason: status === 'stopped' ? 'operator_stop' : 'operator_pause',
            finishedAt: status === 'stopped' ? new Date() : null,
            targetProfile: updatedTargetProfile,
            agentState: { ...agentState, status: 'stopping', stop_requested_at: now },
          },
        });
      }
      await tx.webScanExecutionLease.updateMany({
        where: { scanId, cancelRequestedAt: null },
        data: { cancelRequestedAt: new Date() },
      });
    }
    if (isLiveWebScan && status === 'pending') {
      const campaign = await tx.webCampaign.findUnique({ where: { scanId } });
      if (campaign && campaign.state !== 'completed') {
        if (existing.status !== 'pending') {
          const [retryableRows, authFailedRows] = await Promise.all([
            tx.webTask.findMany({ where: { scanId, state: 'skipped' }, select: { id: true, result: true } }),
            tx.webTask.findMany({ where: { scanId, state: 'failed' }, select: { id: true, result: true } }),
          ]);
          const requeueAuthIds = retryableRows
            .filter((task) =>
              ['auth_profile_unready', 'authenticated_session_unavailable', 'auth_transport_unavailable'].includes(
                task.result?.diagnostic?.code
              )
            )
            .map((task) => task.id);
          if (requeueAuthIds.length) {
            await tx.webTask.updateMany({
              where: { id: { in: requeueAuthIds }, state: 'skipped' },
              data: { state: 'pending', summary: 'requeued after auth profile was updated', result: null },
            });
          }
          const requeueProviderAuthIds = authFailedRows
            .filter((task) => task.result?.diagnostic?.code === 'auth_failed')
            .map((task) => task.id);
          if (requeueProviderAuthIds.length) {
            await tx.webTask.updateMany({
              where: { id: { in: requeueProviderAuthIds }, state: 'failed' },
              data: {
                state: 'pending',
                attempts: 0,
                summary: 'requeued after provider authentication was refreshed',
                result: null,
              },
            });
          }
          const budget = campaign.budget && typeof campaign.budget === 'object' ? campaign.budget : {};
          const targetProfile =
            campaign.targetProfile &&
            typeof campaign.targetProfile === 'object' &&
            !Array.isArray(campaign.targetProfile)
              ? campaign.targetProfile
              : {};
          const hasAuthGap =
            (Array.isArray(targetProfile.auth_profile_preflight) &&
              targetProfile.auth_profile_preflight.some((profile) => profile?.status !== 'ready')) ||
            (Array.isArray(targetProfile.auth_results) &&
              targetProfile.auth_results.some((result) => result?.status !== 'authenticated'));
          await tx.webCampaign.update({
            where: { scanId },
            data: {
              state: 'pending',
              phase: 'coordinate',
              stopReason: null,
              startedAt: null,
              finishedAt: null,
              budget: { ...budget, concurrency: Math.max(1, Number(budget.concurrency) || 1) },
              ...(campaign.agentState && typeof campaign.agentState === 'object'
                ? {
                    agentState: {
                      ...campaign.agentState,
                      status: 'ready',
                    },
                  }
                : {}),
              targetProfile: {
                ...targetProfile,
                mailbox_preflight_complete: false,
                ...(hasAuthGap ? { force_discovery_on_resume: true } : {}),
              },
            },
          });
        }
      }
    }
  }

  const availabilityChecker = assertAvailable || transactionModelAvailabilityChecker(tx, availabilityOptions);
  Object.assign(data, await validateScanRuntimeUpdate(body, existing, { assertAvailable: availabilityChecker }));
  const runtimeSelectionChanged = ['model', 'modelProvider', 'harness'].some(
    (key) => Object.prototype.hasOwnProperty.call(data, key) && data[key] !== existing[key]
  );
  if (runtimeSelectionChanged && existing.targetKind && WEB_TARGET_KINDS.includes(existing.targetKind)) {
    const failedTasks = await tx.webTask.findMany({
      where: { scanId, state: 'failed' },
      select: { id: true, result: true },
    });
    const retryIds = failedTasks
      .filter((task) => task.result?.diagnostic && task.result.diagnostic.retryable !== true)
      .map((task) => task.id);
    if (retryIds.length) {
      await tx.webTask.updateMany({
        where: { id: { in: retryIds }, state: 'failed' },
        data: { state: 'pending', summary: 'requeued after the selected model or harness changed', result: null },
      });
    }
  }
  if (Object.keys(data).length === 0) {
    throw new ValidationError([{ field: 'scan', message: 'Provide a status or runtime setting to update.' }]);
  }

  const scan = await tx.scan.update({ where: { id: scanId }, data });
  return { kind: 'updated', scan };
}

export async function deleteScanIfSafe(tx, scanId) {
  await lockScanForMutation(tx, scanId);
  const existing = await tx.scan.findUnique({ where: { id: scanId } });
  if (!existing) return { kind: 'not-found' };
  if (!DELETABLE_SCAN_STATUSES.has(existing.status)) {
    return { kind: 'not-terminal', status: existing.status };
  }

  if (existing.targetKind && WEB_TARGET_KINDS.includes(existing.targetKind)) {
    const activeLeaseCount = await tx.webScanExecutionLease.count({
      where: {
        scanId,
        heartbeatAt: { gt: new Date(Date.now() - WEB_SCAN_LEASE_STALE_MS) },
      },
    });
    if (activeLeaseCount > 0) return { kind: 'in-use', activeLeaseCount };
    await tx.webScanExecutionLease.deleteMany({ where: { scanId } });
  } else {
    const [runningStepCount, runningPostProcessCount] = await Promise.all([
      tx.stepMetadata.count({ where: { scanId, status: 'running' } }),
      tx.postProcessMetadata.count({ where: { scanId, status: 'running' } }),
    ]);
    if (runningStepCount > 0 || runningPostProcessCount > 0) {
      return { kind: 'in-use', runningStepCount, runningPostProcessCount };
    }
  }

  await deleteScanOwnedData(tx, scanId);
  return { kind: 'deleted' };
}

// GET /api/scans?status=running
router.get('/', async (req, res, next) => {
  try {
    const { status } = req.query;
    const where = {};
    if (status === 'running') where.status = { in: ACTIVE_SCAN_STATUSES };
    else if (status && status !== 'all') where.status = status;
    const pagination = scanListPagination(req.query);
    if (!pagination) {
      const scans = await prisma.scan.findMany({ where, orderBy: SCAN_LIST_ORDER });
      return res.json(await assembleScans(scans));
    }

    const [totalItems, runningCount, scans] = await Promise.all([
      prisma.scan.count({ where }),
      prisma.scan.count({ where: { status: { in: ACTIVE_SCAN_STATUSES } } }),
      prisma.scan.findMany({
        where,
        orderBy: SCAN_LIST_ORDER,
        skip: pagination.skip,
        take: pagination.pageSize,
      }),
    ]);
    const items = await assembleScans(scans);
    res.json({
      items,
      page: pagination.page,
      pageSize: pagination.pageSize,
      totalItems,
      totalPages: Math.max(1, Math.ceil(totalItems / pagination.pageSize)),
      startIndex: pagination.skip,
      endIndex: pagination.skip + items.length,
      runningCount,
    });
  } catch (e) {
    next(e);
  }
});

// GET /api/scans/:id
router.get('/:id', async (req, res, next) => {
  try {
    const scan = await prisma.scan.findUnique({ where: { id: BigInt(req.params.id) } });
    if (!scan) return res.status(404).json({ error: 'Scan not found.' });
    res.json(await assembleScan(scan));
  } catch (e) {
    next(e);
  }
});

// GET /api/scans/:id/vulnerabilities — ranked findings for a scan.
router.get('/:id/vulnerabilities', async (req, res, next) => {
  try {
    const id = BigInt(req.params.id);
    const scan = await prisma.scan.findUnique({ where: { id } });
    if (!scan) return res.status(404).json({ error: 'Scan not found.' });
    const includeDuplicates = req.query.includeDuplicates === '1' || req.query.includeDuplicates === 'true';
    const allVulns = await prisma.vulnerability.findMany({
      where: { scanId: id },
      orderBy: [{ rank: 'asc' }, { id: 'asc' }],
    });
    const vulns = includeDuplicates ? allVulns : allVulns.filter((v) => v.dedupeIsCanonical !== false);
    const enrichments = await prisma.vulnerabilityEnrichment.findMany({
      where: { scanId: id },
      orderBy: [{ id: 'asc' }],
    });
    const enrichmentsByVulnerability = new Map();
    for (const e of enrichments) {
      const key = e.vulnerabilityId.toString();
      if (!enrichmentsByVulnerability.has(key)) enrichmentsByVulnerability.set(key, []);
      enrichmentsByVulnerability.get(key).push(e);
    }
    const duplicateIdsByCanonical = new Map();
    for (const v of allVulns) {
      if (v.dedupeIsCanonical !== false || !v.dedupeCanonicalId) continue;
      const key = v.dedupeCanonicalId.toString();
      if (!duplicateIdsByCanonical.has(key)) duplicateIdsByCanonical.set(key, []);
      duplicateIdsByCanonical.get(key).push(v.id);
    }
    res.json(
      vulns.map((v) =>
        serializeVulnerability(v, {
          enrichments: enrichmentsByVulnerability.get(v.id.toString()) || [],
          duplicateIds: duplicateIdsByCanonical.get(v.id.toString()) || [],
        })
      )
    );
  } catch (e) {
    next(e);
  }
});

// GET /api/scans/:id/review-export — versioned metadata for offline adjudication.
router.get('/:id/review-export', async (req, res, next) => {
  try {
    const id = BigInt(req.params.id);
    const report = await loadReviewExport(prisma, id);
    if (!report) return res.status(404).json({ error: 'Scan not found.' });
    res.set('Cache-Control', 'no-store');
    res.attachment(`open-kritt-scan-${id}-review.json`);
    return res.json(report);
  } catch (e) {
    next(e);
  }
});

// POST /api/scans — create a scan now or place it behind active scans.
const AUTO_WORKFLOW_IDS = new Set(['auto', '__auto_web__']);

function webTargetSummary(body) {
  const kind = String(body?.target_kind ?? body?.targetKind ?? 'web_app');
  const rawList = body?.target_domains ?? body?.targetDomains ?? [];
  const entries = Array.isArray(rawList)
    ? [...rawList]
    : String(rawList || '')
        .split(/[\s,;]+/)
        .filter(Boolean);
  // A single-domain target carries its host in target_domain rather than a list.
  const singleDomain = body?.target_domain ?? body?.targetDomain;
  if (singleDomain) entries.push(String(singleDomain));
  const startUrls = [body?.target_url ?? body?.targetUrl].filter(Boolean).map(String);
  return { kind, entries, startUrls };
}

router.post('/', async (req, res, next) => {
  try {
    const requestedWorkflow = `${req.body?.workflowId ?? req.body?.workflow_id ?? ''}`.trim();
    const targetKind = String(req.body?.target_kind ?? req.body?.targetKind ?? 'repository');
    const wantsAuto =
      Boolean(req.body?.autoWorkflow ?? req.body?.auto_workflow) ||
      AUTO_WORKFLOW_IDS.has(requestedWorkflow) ||
      (WEB_TARGET_KINDS.includes(targetKind) && !requestedWorkflow);
    let requestBody = req.body;
    if (wantsAuto) {
      if (!WEB_TARGET_KINDS.includes(targetKind)) {
        throw new ValidationError([
          { field: 'workflowId', message: 'Automatic target workflows are only available for live web targets.' },
        ]);
      }
      const workflow = await ensureWebWorkflow(prisma, webTargetSummary(req.body));
      requestBody = { ...req.body, workflowId: workflow.id.toString() };
    }

    if (WEB_TARGET_KINDS.includes(targetKind)) {
      const defaultWebAuth = await getDefaultWebAuthProfile({ client: prisma });
      if (defaultWebAuth?.error) {
        throw new ValidationError([{ field: 'auth_profiles', message: defaultWebAuth.error }]);
      }
      if (defaultWebAuth) {
        const suppliedProfiles = requestBody?.auth_profiles ?? requestBody?.authProfiles ?? [];
        const profiles = Array.isArray(suppliedProfiles) ? [...suppliedProfiles] : suppliedProfiles;
        if (Array.isArray(profiles)) {
          const secretRef = `${defaultWebAuth.identityId}.json`;
          const existing = profiles.findIndex(
            (profile) => String(profile?.secret_ref ?? profile?.secretRef ?? '') === secretRef
          );
          if (existing >= 0) {
            const profile = profiles[existing];
            if (defaultWebAuth.mailboxConnectionId) {
              profiles[existing] = {
                ...profile,
                mailbox_connection_id: defaultWebAuth.mailboxConnectionId,
              };
            }
          } else {
            if (profiles.length >= 10) {
              throw new ValidationError([
                {
                  field: 'auth_profiles',
                  message:
                    'The default web test account is enabled; remove a manual profile so it can be included (10 profile limit).',
                },
              ]);
            }
            const labels = new Set(
              profiles
                .map((profile) =>
                  String(profile?.label ?? '')
                    .trim()
                    .toLowerCase()
                )
                .filter(Boolean)
            );
            let label = defaultWebAuth.profile.label;
            let suffix = 1;
            while (labels.has(label.toLowerCase())) {
              suffix += 1;
              label = `pah-hunts-${suffix}`;
            }
            profiles.unshift({ ...defaultWebAuth.profile, label });
          }
          requestBody = { ...requestBody, auth_profiles: profiles };
        }
      }
    }

    if (WEB_TARGET_KINDS.includes(targetKind)) {
      const postScriptValue = requestBody?.postScriptId ?? requestBody?.post_script_id;
      if (postScriptValue === undefined || postScriptValue === null || `${postScriptValue}`.trim() === '') {
        const defaultPostScript = await prisma.postScript.findFirst({
          where: {
            name: { startsWith: WEB2_DEFAULT_POST_SCRIPT_PREFIX },
            targetProfile: 'web2',
            managedBy: 'open-kritt',
            stale: false,
          },
          orderBy: [{ resourceVersion: 'desc' }, { id: 'desc' }],
          select: { id: true },
        });
        if (defaultPostScript) requestBody = { ...requestBody, postScriptId: defaultPostScript.id.toString() };
      }
      const config =
        requestBody?.configuration &&
        typeof requestBody.configuration === 'object' &&
        !Array.isArray(requestBody.configuration)
          ? requestBody.configuration
          : {};
      const requestedRankerIds =
        requestBody?.severity_ranker_ids ?? requestBody?.severityRankerIds ?? config.severity_ranker_ids;
      const hasRankers = Array.isArray(requestedRankerIds)
        ? requestedRankerIds.length > 0
        : typeof requestedRankerIds === 'string' && requestedRankerIds.trim() !== '';
      if (!hasRankers) {
        const defaultRankers = await prisma.severityRanker.findMany({
          where: { name: { in: DEFAULT_SEVERITY_RANKER_NAMES }, stale: false },
        });
        const compatibleDefaultIds = defaultRankers
          .filter((ranker) => resourceSupportsTarget(ranker, targetKind, 'web2'))
          .map((ranker) => ranker.id.toString());
        requestBody = { ...requestBody, severity_ranker_ids: compatibleDefaultIds };
      }
    }

    const targetProfile = targetProfileForScan(targetKind, requestBody?.target_profile ?? requestBody?.targetProfile);
    const targetConfiguration =
      requestBody?.configuration &&
      typeof requestBody.configuration === 'object' &&
      !Array.isArray(requestBody.configuration)
        ? requestBody.configuration
        : {};
    const explicitlyConfiguredSkills =
      requestBody?.agentSkillIds ??
      requestBody?.agent_skill_ids ??
      targetConfiguration.agent_skill_ids ??
      targetConfiguration.agent_skills;
    if (targetProfile === 'web2' && explicitlyConfiguredSkills === undefined) {
      const defaultSkills = await prisma.agentSkill.findMany({
        where: { targetProfile: 'web2', managedBy: 'open-kritt', stale: false, slug: { startsWith: 'web2-' } },
        orderBy: { slug: 'asc' },
        select: { id: true },
      });
      requestBody = { ...requestBody, agentSkillIds: defaultSkills.map(({ id }) => id.toString()) };
    }
    if (targetProfile === 'web3' && explicitlyConfiguredSkills === undefined) {
      const candidates = await prisma.agentSkill.findMany({
        where: {
          targetProfile: 'web3',
          managedBy: 'open-kritt',
          stale: false,
          OR: [{ slug: { startsWith: 'pashov-solidity-auditor-v' } }, { slug: { startsWith: 'pashov-xray-v' } }],
        },
        orderBy: [{ resourceVersion: 'desc' }, { id: 'desc' }],
        select: { id: true, slug: true, resourceVersion: true },
      });
      const latestByFamily = new Map();
      for (const skill of candidates) {
        const family = skill.slug.startsWith('pashov-solidity-auditor-v') ? 'pashov-solidity-auditor' : 'pashov-xray';
        if (!latestByFamily.has(family)) latestByFamily.set(family, skill);
      }
      requestBody = { ...requestBody, agentSkillIds: [...latestByFamily.values()].map(({ id }) => id.toString()) };
    }

    const valid = validateScan(requestBody, { localNames: localRepoNames() });
    await assertModelSelectionAvailable(valid);
    const activeScanCount = await prisma.scan.count({ where: { status: { in: ACTIVE_SCAN_STATUSES } } });
    const { settings: runtimeSettings } = await readRuntimeSettings();
    const maxConcurrentScans = runtimeSettings.maxConcurrentScans.value;
    const launchDecision = scanLaunchDecision(req.body, activeScanCount, maxConcurrentScans);
    if (launchDecision.kind === 'choice-required') {
      return res.status(409).json({
        error: 'Another scan is running. Choose whether to start immediately or queue this scan.',
        code: 'scan_launch_policy_required',
        errors: [
          {
            field: 'launchPolicy',
            message: 'Choose whether to start immediately or queue this scan.',
          },
        ],
      });
    }

    const configurationObject =
      valid.configuration && typeof valid.configuration === 'object' && !Array.isArray(valid.configuration)
        ? valid.configuration
        : {};
    const configuredPostScriptIds = [
      ...new Set(
        [
          `${valid.postScriptId}`,
          ...(Array.isArray(configurationObject.post_script_ids)
            ? configurationObject.post_script_ids
            : Array.isArray(configurationObject.post_scripts)
              ? configurationObject.post_scripts
              : []
          ).map((id) => `${id}`),
        ].filter((id) => id.trim() !== '')
      ),
    ];
    const invalidPostScriptIds = configuredPostScriptIds.filter((id) => !/^\d+$/.test(id));
    const queryPostScriptIds = configuredPostScriptIds.filter((id) => /^\d+$/.test(id));
    const requestedAgentSkills =
      requestBody?.agentSkillIds ??
      requestBody?.agent_skill_ids ??
      configurationObject.agent_skill_ids ??
      configurationObject.agent_skills ??
      [];
    const configuredAgentSkillIds = [
      ...new Set(
        (Array.isArray(requestedAgentSkills)
          ? requestedAgentSkills
          : typeof requestedAgentSkills === 'string'
            ? requestedAgentSkills.split(',')
            : []
        )
          .map((item) => (item && typeof item === 'object' ? item.id : item))
          .map((id) => `${id}`.trim())
          .filter(Boolean)
      ),
    ];
    const invalidAgentSkillIds = configuredAgentSkillIds.filter((id) => !/^\d+$/.test(id));
    const queryAgentSkillIds = configuredAgentSkillIds.filter((id) => /^\d+$/.test(id));
    const requestedSeverityRankers =
      req.body?.severity_ranker_ids ?? req.body?.severityRankerIds ?? configurationObject.severity_ranker_ids ?? [];
    const configuredSeverityRankerIds = [
      ...new Set(
        (Array.isArray(requestedSeverityRankers)
          ? requestedSeverityRankers
          : typeof requestedSeverityRankers === 'string'
            ? requestedSeverityRankers.split(',')
            : []
        )
          .map((id) => `${id}`.trim())
          .filter(Boolean)
      ),
    ];
    const invalidSeverityRankerIds = configuredSeverityRankerIds.filter((id) => !/^\d+$/.test(id));
    const querySeverityRankerIds = configuredSeverityRankerIds.filter((id) => /^\d+$/.test(id));

    const created = await prisma.$transaction(async (tx) => {
      await lockScanConfigurationResources(tx, {
        workflowId: BigInt(valid.workflowId),
        postScriptIds: queryPostScriptIds.map((id) => BigInt(id)),
        agentSkillIds: queryAgentSkillIds.map((id) => BigInt(id)),
      });
      const mailboxIds = [
        ...new Set((valid.authProfiles || []).map((profile) => profile.mailboxConnectionId).filter(Boolean)),
      ];
      const [workflow, postScripts, agentSkills, severityRankers, mailboxes] = await Promise.all([
        tx.workflow.findUnique({ where: { id: BigInt(valid.workflowId) } }),
        tx.postScript.findMany({ where: { id: { in: queryPostScriptIds.map((id) => BigInt(id)) } } }),
        tx.agentSkill.findMany({ where: { id: { in: queryAgentSkillIds.map((id) => BigInt(id)) } } }),
        tx.severityRanker.findMany({ where: { id: { in: querySeverityRankerIds.map((id) => BigInt(id)) } } }),
        mailboxIds.length
          ? tx.webMailboxConnection.findMany({
              where: { id: { in: mailboxIds.map((id) => BigInt(id)) } },
              select: { id: true, status: true },
            })
          : Promise.resolve([]),
      ]);
      const postScriptMap = new Map(postScripts.map((ps) => [ps.id.toString(), ps]));
      const agentSkillMap = new Map(agentSkills.map((skill) => [skill.id.toString(), skill]));
      const severityRankerMap = new Map(severityRankers.map((ranker) => [ranker.id.toString(), ranker]));
      const missingPostScriptIds = queryPostScriptIds.filter((id) => !postScriptMap.has(id));
      const missingAgentSkillIds = queryAgentSkillIds.filter((id) => !agentSkillMap.has(id));
      const missingSeverityRankerIds = querySeverityRankerIds.filter((id) => !severityRankerMap.has(id));
      const foundMailboxIds = new Set(mailboxes.map((mailbox) => mailbox.id.toString()));
      const missingMailboxIds = mailboxIds.filter((id) => !foundMailboxIds.has(id));
      const unreadyMailboxIds = mailboxes
        .filter((mailbox) => mailbox.status !== 'ready')
        .map((mailbox) => mailbox.id.toString());
      const postScript = postScriptMap.get(`${valid.postScriptId}`);
      const errors = [];
      if (!workflow) errors.push({ field: 'workflowId', message: 'Workflow does not exist.' });
      if (!postScript) errors.push({ field: 'postScriptId', message: 'Post-script does not exist.' });
      if (invalidPostScriptIds.length)
        errors.push({
          field: 'postScriptIds',
          message: `Post-script id(s) are invalid: ${invalidPostScriptIds.join(', ')}.`,
        });
      if (missingPostScriptIds.length)
        errors.push({
          field: 'postScriptIds',
          message: `Post-script(s) do not exist: ${missingPostScriptIds.join(', ')}.`,
        });
      if (invalidAgentSkillIds.length)
        errors.push({
          field: 'agentSkillIds',
          message: `Agent skill id(s) are invalid: ${invalidAgentSkillIds.join(', ')}.`,
        });
      if (missingAgentSkillIds.length)
        errors.push({
          field: 'agentSkillIds',
          message: `Agent skill(s) do not exist: ${missingAgentSkillIds.join(', ')}.`,
        });
      if (invalidSeverityRankerIds.length)
        errors.push({
          field: 'severity_ranker_ids',
          message: `Severity ranker id(s) are invalid: ${invalidSeverityRankerIds.join(', ')}.`,
        });
      if (missingSeverityRankerIds.length)
        errors.push({
          field: 'severity_ranker_ids',
          message: `Severity ranker(s) do not exist: ${missingSeverityRankerIds.join(', ')}.`,
        });
      if (missingMailboxIds.length)
        errors.push({
          field: 'auth_profiles.mailbox_connection_id',
          message: 'A selected mailbox connection does not exist.',
        });
      if (unreadyMailboxIds.length)
        errors.push({
          field: 'auth_profiles.mailbox_connection_id',
          message: 'Check every selected mailbox connection before starting this scan.',
        });
      if (errors.length) throw new ValidationError(errors);

      const incompatible = [];
      if (workflow && !workflowSupportsScanSelection(workflow, valid.targetKind, valid.targetProfile)) {
        incompatible.push({ field: 'workflowId', name: workflow.name, reason: workflow.stale ? 'stale' : 'profile' });
      }
      for (const script of postScripts) {
        if (!resourceSupportsScanSelection(script, valid.targetKind, valid.targetProfile)) {
          incompatible.push({ field: 'postScriptIds', name: script.name, reason: script.stale ? 'stale' : 'profile' });
        }
      }
      for (const skill of agentSkills) {
        if (!resourceSupportsScanSelection(skill, valid.targetKind, valid.targetProfile)) {
          incompatible.push({ field: 'agentSkillIds', name: skill.name, reason: skill.stale ? 'stale' : 'profile' });
        }
      }
      for (const ranker of severityRankers) {
        if (!resourceSupportsScanSelection(ranker, valid.targetKind, valid.targetProfile)) {
          incompatible.push({
            field: 'severity_ranker_ids',
            name: ranker.name,
            reason: ranker.stale ? 'stale' : 'profile',
          });
        }
      }
      if (incompatible.length) {
        throw new ValidationError(
          incompatible.map(({ field, name, reason }) => ({
            field,
            message:
              reason === 'stale'
                ? `“${name}” is stale and cannot be used for a new scan. Refresh it or duplicate it first.`
                : `“${name}” is tagged for a different target profile. Choose a compatible resource.`,
          }))
        );
      }

      if (workflow && workflow.name === 'pah-full-audit') {
        const configuredPasses = Number(configurationObject.pah_loop_passes ?? 3);
        if (!Number.isInteger(configuredPasses) || configuredPasses < 1 || configuredPasses > 3) {
          throw new ValidationError([
            {
              field: 'configuration.pah_loop_passes',
              message: 'PAH discovery passes must be an integer from 1 to 3.',
            },
          ]);
        }
        configurationObject.pah_loop_passes = configuredPasses;
      }

      const severityRankerExtra = String(
        req.body?.severity_ranker_extra ??
          req.body?.severityRankerExtra ??
          configurationObject.severity_ranker_extra ??
          ''
      ).trim();
      const rankersInSelectionOrder = querySeverityRankerIds
        .map((rankerId) => severityRankerMap.get(rankerId))
        .filter(Boolean);
      const severityRanker = WEB_TARGET_KINDS.includes(valid.targetKind)
        ? [...rankersInSelectionOrder.map((ranker) => ranker.content), severityRankerExtra].filter(Boolean).join('\n\n')
        : valid.severityRanker;
      if (!severityRanker.trim()) {
        throw new ValidationError([
          {
            field: 'severity_ranker_ids',
            message: 'Select a target-compatible severity ranker or provide additional target-specific ranking rules.',
          },
        ]);
      }

      // The selected workflow and post-scripts declare which extra.<key> values
      // their prompts expect. Derive workflow keys from the steps (authoritative)
      // unioned with the stored array, so this also supports workflows saved before
      // the extra field existed. Every selected-config key must be supplied.
      const wfSteps = workflow.stepIds?.length
        ? await tx.step.findMany({ where: { id: { in: workflow.stepIds } } })
        : [];
      const selectedPostScripts = queryPostScriptIds.map((id) => postScriptMap.get(id));
      if (workflow.name === 'pah-full-audit-v2-evaluation') {
        try {
          validateEvaluationGateOrder(selectedPostScripts);
        } catch (error) {
          throw new ValidationError([{ field: 'post_script_ids', message: error.message }]);
        }
      }
      const expectedExtra = requiredScanExtraKeys(workflow, wfSteps, selectedPostScripts);
      const providedExtra = valid.extra && typeof valid.extra === 'object' ? valid.extra : {};
      const missingExtra = expectedExtra.filter((k) => {
        const v = providedExtra[k];
        return v === undefined || v === null || (typeof v === 'string' && v.trim() === '');
      });
      if (missingExtra.length) {
        throw new ValidationError(
          missingExtra.map((k) => ({
            field: `extra.${k}`,
            message: `Extra value "${k}" is required by the selected workflow or post-scripts.`,
          }))
        );
      }
      // Keep only the keys the selected workflow and post-scripts expect.
      const extra = {};
      for (const k of expectedExtra) extra[k] = providedExtra[k];

      // Structured dependencies for the engine; the legacy text[] keeps the addresses/names.
      const dependenciesDetail = valid.dependencies.map((d) => ({
        kind: d.kind,
        repo_full: d.repoFull,
        commit_sha: d.commitSha,
      }));

      const scan = await tx.scan.create({
        data: {
          workflowId: workflow.id,
          postScriptId: postScript.id,
          repoFull: valid.repoFull,
          repoKind: valid.repoKind,
          commitSha: valid.commitSha,
          repoScope: valid.repoScope,
          targetKind: valid.targetKind,
          targetSpec: valid.targetSpec,
          scopePolicy: valid.scopePolicy,
          dependencies: valid.dependencies.map((d) => d.repoFull),
          dependenciesDetail,
          agentSkillIds: queryAgentSkillIds.map((id) => BigInt(id)),
          configuration: {
            ...configurationObject,
            assessment_snapshot: null,
            ...(workflow.name.startsWith('pah-full-audit')
              ? {
                  assessment_snapshot: snapshotAssessmentResources({
                    workflow,
                    steps: wfSteps,
                    skills: agentSkills,
                    postScripts: selectedPostScripts,
                    rankers: rankersInSelectionOrder,
                    settings: {
                      model: valid.model,
                      provider: valid.modelProvider,
                      harness: valid.harness,
                      thinkingEffort: valid.thinkingEffort,
                      severityRanker,
                      configuration: configurationObject,
                    },
                  }),
                }
              : {}),

            target_profile: valid.targetProfile,
            post_script_ids: configuredPostScriptIds,
            agent_skill_ids: configuredAgentSkillIds,
            severity_ranker_ids: configuredSeverityRankerIds,
          },
          model: valid.model,
          modelProvider: valid.modelProvider,
          harness: valid.harness,
          thinkingEffort: valid.thinkingEffort,
          severityRanker,
          status: launchDecision.status,
          jobLimit: valid.jobLimit,
          // Legacy JSON column retained for existing schema compatibility; scan columns are authoritative.
          config: {},
          // scopes must include files, lines.
          scopes: { files: [], lines: [] },
          extra: expectedExtra.length ? extra : null,
        },
      });
      if (valid.targetRequestHeaders?.length) {
        const dataRoot = process.env.OPEN_KRITT_ENGINE_DATA_DIR;
        if (!dataRoot) {
          throw new Error('The private scan data directory is required to store custom target request headers.');
        }
        await writePrivateJson(
          path.join(path.resolve(dataRoot), 'scan-request-headers'),
          `${scan.id}.json`,
          valid.targetRequestHeaders
        );
      }
      if (valid.scopePolicy) {
        await tx.scanTarget.createMany({
          data: valid.scopePolicy.hosts.map((host) => ({
            scanId: scan.id,
            value: host.value,
            state: host.state,
            source: host.source,
          })),
          skipDuplicates: true,
        });
      }
      if (valid.authProfiles?.length) {
        await tx.scanAuthProfile.createMany({
          data: valid.authProfiles.map((profile) => ({
            scanId: scan.id,
            label: profile.label,
            kind: profile.kind,
            role: profile.role,
            secretRef: profile.secretRef,
            mailboxConnectionId: profile.mailboxConnectionId ? BigInt(profile.mailboxConnectionId) : null,
            status: profile.status,
          })),
          skipDuplicates: true,
        });
      }
      // Keep every security scan visible in PAH, regardless of whether it is
      // a repository/Web3 workflow or a live Web2 target. PAH is the shared
      // evidence and triage surface, not a workflow-name feature flag.
      await tx.pahCampaign.create({
        data: {
          scanId: scan.id,
          mode: 'discovery',
          status: 'active',
          config: {
            workflowId: workflow.id.toString(),
            workflowName: workflow.name,
            targetProfile: valid.targetProfile,
            targetKind: valid.targetKind,
            createdWithScan: true,
          },
        },
      });
      return scan;
    });
    res.status(201).json(await assembleScan(created));
  } catch (e) {
    next(e);
  }
});

function serializeAuthProfile(profile) {
  return {
    id: profile.id.toString(),
    label: profile.label,
    kind: profile.kind,
    role: profile.role,
    secretRef: profile.secretRef,
    mailboxConnectionId: profile.mailboxConnectionId?.toString() ?? null,
    status: profile.status,
    lastError: profile.lastError,
  };
}

function serializeScanTarget(target) {
  return {
    id: target.id.toString(),
    value: target.value,
    state: target.state,
    source: target.source,
    scheme: target.scheme ?? null,
    port: target.port ?? null,
    tech: target.tech ?? null,
    observations: target.observations ?? [],
    firstSeen: target.firstSeen,
    lastSeen: target.lastSeen,
  };
}

function serializeHttpEndpoint(endpoint) {
  return {
    id: endpoint.id.toString(),
    targetId: endpoint.targetId.toString(),
    method: endpoint.method,
    url: endpoint.url,
    path: endpoint.path,
    params: endpoint.params ?? [],
    bodyParams: endpoint.bodyParams ?? [],
    authRequired: endpoint.authRequired ?? null,
    authProfiles: endpoint.authProfiles ?? [],
    contentType: endpoint.contentType ?? null,
    responseStatus: endpoint.responseStatus ?? null,
    observations: endpoint.observations ?? [],
    source: endpoint.source,
    riskHints: endpoint.riskHints ?? [],
    firstSeen: endpoint.firstSeen,
    lastSeen: endpoint.lastSeen,
  };
}

function safeWebTaskInput(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) return null;
  const redactUrl = (value) => {
    try {
      const url = new URL(String(value));
      url.search = '';
      url.hash = '';
      return url.toString();
    } catch {
      return String(value || '').split(/[?#]/, 1)[0];
    }
  };
  return {
    url: input.url ? redactUrl(input.url) : null,
    method: String(input.method || 'GET'),
    path: String(input.path || ''),
    routeTemplate: String(input.route_template || input.routeTemplate || ''),
    params: Array.isArray(input.params) ? input.params.map(String) : [],
    candidateRoutes: Array.isArray(input.candidate_routes)
      ? input.candidate_routes.map((route) => ({
          url: redactUrl(route?.url),
          method: String(route?.method || 'GET'),
          path: String(route?.path || ''),
          routeTemplate: String(route?.route_template || route?.routeTemplate || ''),
          params: Array.isArray(route?.params) ? route.params.map(String) : [],
        }))
      : [],
  };
}

function safeCandidateDiagnostic(item) {
  if (!item || typeof item !== 'object' || Array.isArray(item)) return null;
  const raw =
    item.candidate && typeof item.candidate === 'object' && !Array.isArray(item.candidate) ? item.candidate : {};
  const candidateUrl = (() => {
    try {
      const url = new URL(String(raw.url || ''));
      url.username = '';
      url.password = '';
      url.search = [...new Set(url.searchParams.keys())].map((key) => `${encodeURIComponent(key)}=`).join('&');
      url.hash = '';
      return url.toString();
    } catch {
      return null;
    }
  })();
  const candidate = {};
  for (const key of ['title', 'severity', 'method', 'parameter', 'description', 'evidence', 'confidence']) {
    if (typeof raw[key] === 'string') candidate[key] = raw[key].slice(0, key === 'evidence' ? 4_000 : 2_000);
  }
  if (candidateUrl) candidate.url = candidateUrl;
  return {
    candidateIndex: Number.isInteger(item.candidate_index) ? item.candidate_index : null,
    stage: String(item.stage || 'unknown').slice(0, 40),
    reason: String(item.reason || '').slice(0, 500),
    evidenceId: typeof item.evidence_id === 'string' ? item.evidence_id.slice(0, 300) : null,
    candidate,
  };
}

function safeCampaignExecution(value) {
  if (!value || typeof value !== 'object') return null;
  const attempts = Array.isArray(value.fallback_attempts) ? value.fallback_attempts : [];
  const redactTarget = (raw) => {
    try {
      const url = new URL(String(raw || ''));
      url.username = '';
      url.password = '';
      url.search = [...new Set(url.searchParams.keys())].map((key) => `${encodeURIComponent(key)}=`).join('&');
      url.hash = '';
      return url.toString();
    } catch {
      return String(raw || '').split(/[?#]/, 1)[0];
    }
  };
  const traceArtifact = value.trace_artifact && typeof value.trace_artifact === 'object' ? value.trace_artifact : null;
  const followUp = value.follow_up && typeof value.follow_up === 'object' ? value.follow_up : null;
  const requestEvents = Array.isArray(value.request_events) ? value.request_events : [];
  return {
    code: value.code ? String(value.code).slice(0, 96) : null,
    message: value.message ? String(value.message).slice(0, 500) : null,
    stage: value.stage ? String(value.stage).slice(0, 96) : null,
    exitCode: Number.isInteger(value.exit_code) ? value.exit_code : null,
    dockerMessage: value.docker_message ? String(value.docker_message).slice(0, 500) : null,
    stderrExcerpt: value.stderr_excerpt ? String(value.stderr_excerpt).slice(0, 500) : null,
    provider: value.provider ? String(value.provider).slice(0, 80) : null,
    model: value.model ? String(value.model).slice(0, 160) : null,
    durationMs: Number(value.duration_ms) || 0,
    retryable: Boolean(value.retryable),
    fallbackAttempts: attempts.map((attempt) => ({
      provider: attempt?.provider ? String(attempt.provider).slice(0, 80) : null,
      model: attempt?.model ? String(attempt.model).slice(0, 160) : null,
      state: String(attempt?.state || '').slice(0, 32),
      code: attempt?.code ? String(attempt.code).slice(0, 96) : null,
      message: attempt?.message ? String(attempt.message).slice(0, 500) : null,
      diagnostic: safeCampaignExecution(attempt?.diagnostic),
      durationMs: Number(attempt?.duration_ms) || 0,
      retryable: Boolean(attempt?.retryable),
    })),
    outcome: value.outcome ? String(value.outcome).slice(0, 48) : null,
    requestAuditEnforced: Boolean(value.request_audit_enforced),
    brokerRequestCount: Math.max(0, Number(value.broker_request_count) || 0),
    scopedProxyDecisionCount: Math.max(0, Number(value.scoped_proxy_decision_count) || 0),
    blockedDirectRequestCount: Math.max(0, Number(value.blocked_direct_request_count) || 0),
    parameterValueCount: Math.max(0, Number(value.parameter_value_count) || 0),
    requestEvents: requestEvents.map((event) => ({
      channel: String(event?.channel || '').slice(0, 32),
      timestamp: event?.timestamp ? String(event.timestamp).slice(0, 48) : null,
      requestId: event?.request_id ? String(event.request_id).slice(0, 96) : null,
      method: String(event?.method || '').slice(0, 16),
      target: redactTarget(event?.target),
      host: String(event?.host || '').slice(0, 255),
      scopeState: String(event?.scope_state || '').slice(0, 40),
      allowed: Boolean(event?.allowed),
      status: Number.isInteger(event?.status) ? event.status : null,
      reason: event?.reason ? String(event.reason).slice(0, 500) : null,
      authProfile: event?.auth_profile ? String(event.auth_profile).slice(0, 100) : null,
      queryParameterNames: Array.isArray(event?.query_parameter_names) ? event.query_parameter_names.map(String) : [],
      bodyParameterNames: Array.isArray(event?.body_parameter_names) ? event.body_parameter_names.map(String) : [],
      inputFieldCount: Math.max(0, Number(event?.input_field_count) || 0),
      parameterValueCount: Math.max(0, Number(event?.parameter_value_count) || 0),
      requestBodyBytes: Math.max(0, Number(event?.request_body_bytes) || 0),
      responseBytes: Math.max(0, Number(event?.response_bytes) || 0),
      responseTruncated: Boolean(event?.response_truncated),
    })),
    traceArtifact: traceArtifact
      ? {
          id: /^\d+$/.test(String(traceArtifact.id || '')) ? String(traceArtifact.id) : null,
          relativePath: String(traceArtifact.relative_path || '').slice(0, 400),
          sha256: /^[a-f0-9]{64}$/i.test(String(traceArtifact.sha256 || '')) ? String(traceArtifact.sha256) : null,
        }
      : null,
    followUp: followUp
      ? {
          continueReview: Boolean(followUp.continue_review),
          nextFocus: String(followUp.next_focus || '').slice(0, 2_000),
          evidenceBasis: String(followUp.evidence_basis || '').slice(0, 2_000),
          stopCondition: String(followUp.stop_condition || '').slice(0, 1_000),
          queueReason: followUp.queue_reason ? String(followUp.queue_reason).slice(0, 96) : null,
        }
      : null,
  };
}

function serializeWebTask(task, rolesByLabel = new Map(), representativeStates = new Map()) {
  const result = task.result && typeof task.result === 'object' ? task.result : {};
  const diagnostic = safeCampaignExecution(result.diagnostic);
  const execution = safeCampaignExecution(result.execution);
  const groupedInto = result.grouped_into ? String(result.grouped_into) : null;
  const representativeState = groupedInto ? representativeStates.get(groupedInto) || null : null;
  const representativeComplete = ['done', 'no_signal'].includes(representativeState);
  const safeInput = safeWebTaskInput(task.input);
  const rawRouteOutcomes = Array.isArray(result.route_outcomes) ? result.route_outcomes : [];
  const routeOutcomes = rawRouteOutcomes.length
    ? rawRouteOutcomes
    : (safeInput?.candidateRoutes?.length ? safeInput.candidateRoutes : safeInput?.url ? [safeInput] : []).map(
        (route) => ({
          url: route.url,
          method: route.method,
          params: route.params || [],
          status: 'not_tested',
          summary:
            task.state === 'grouped'
              ? 'This route was grouped; its individual result was not recorded.'
              : 'No per-route outcome was recorded.',
          provenance: 'coordinator',
        })
      );
  return {
    id: task.id.toString(),
    targetId: task.targetId?.toString() ?? null,
    endpointId: task.endpointId?.toString() ?? null,
    vulnClass: task.vulnClass,
    authProfile: task.authProfile,
    priority: task.priority,
    state: task.state,
    attempts: task.attempts,
    role: task.authProfile === 'none' ? 'Unauthenticated' : rolesByLabel.get(task.authProfile) || task.authProfile,
    vulnerabilityId: task.vulnerabilityId?.toString() ?? null,
    findingValidations: Array.isArray(result.finding_validations)
      ? result.finding_validations.map((value) => String(value || 'unverified'))
      : [],
    summary:
      task.state === 'grouped'
        ? representativeComplete
          ? `batched with representative task (${representativeState}); separate route outcome is not recorded`
          : `not tested: representative task ${representativeState || 'is unavailable'}`
        : task.summary,
    input: safeInput,
    routeOutcomes: routeOutcomes.map((outcome) => ({
      url: outcome?.url ? String(outcome.url).slice(0, 2_000) : null,
      method: String(outcome?.method || 'GET').slice(0, 16),
      params: Array.isArray(outcome?.params) ? outcome.params.map(String) : [],
      status: String(outcome?.status || 'not_tested').slice(0, 40),
      summary: String(outcome?.summary || '').slice(0, 500),
      provenance: outcome?.provenance === 'model_reported_unverified' ? 'model_reported_unverified' : 'coordinator',
    })),
    diagnostic,
    execution,
    groupedInto,
    representativeState,
    routeCount: task.state === 'grouped' ? 1 : Number(result.route_count || task.input?.candidate_routes?.length || 1),
    rejectedFindingCandidates: Number.isInteger(result.rejected_finding_candidates)
      ? Math.max(0, result.rejected_finding_candidates)
      : 0,
    candidateDiagnostics: Array.isArray(result.candidate_diagnostics)
      ? result.candidate_diagnostics.map(safeCandidateDiagnostic).filter(Boolean)
      : [],
    candidateArtifact:
      result.candidate_artifact && typeof result.candidate_artifact === 'object'
        ? {
            id: /^\d+$/.test(String(result.candidate_artifact.id || '')) ? String(result.candidate_artifact.id) : null,
            relativePath: String(result.candidate_artifact.relative_path || '').slice(0, 300),
            sha256: /^[a-f0-9]{64}$/i.test(String(result.candidate_artifact.sha256 || ''))
              ? String(result.candidate_artifact.sha256)
              : null,
            candidateCount: Math.max(0, Number(result.candidate_artifact.candidate_count) || 0),
          }
        : null,
    createdAt: task.createdAt,
    updatedAt: task.updatedAt,
  };
}

function serializeWebCampaign(campaign, scopePolicy = null) {
  if (!campaign) return null;
  const agent = campaign.agentState && typeof campaign.agentState === 'object' ? campaign.agentState : null;
  const checkpoint = agent?.checkpoint && typeof agent.checkpoint === 'object' ? agent.checkpoint : {};
  const limit = Number.isInteger(scopePolicy?.max_total_requests) ? scopePolicy.max_total_requests : null;
  const budgetSnapshot = campaign.counters?.scope_request_budget;
  const used = Number.isInteger(budgetSnapshot?.used)
    ? budgetSnapshot.used
    : Math.max(0, Number(campaign.counters?.requests) || 0);
  return {
    id: campaign.id.toString(),
    phase: campaign.phase,
    state: campaign.state,
    stopReason: campaign.stopReason,
    budget: campaign.budget ?? {},
    counters: campaign.counters ?? {},
    requestBudget: {
      limit,
      used,
      remaining: limit === null ? null : Math.max(0, limit - used),
      unit: 'scoped budget units include proxy decisions and bounded DNS candidate lookups; HTTPS CONNECT tunnels may carry multiple HTTP requests',
    },
    targetProfile: campaign.targetProfile ?? {},
    agentState: agent
      ? {
          mode: String(agent.mode || ''),
          status: String(agent.status || ''),
          turn: Math.max(0, Number(agent.turn) || 0),
          sessionResumable: Boolean(agent.codex_session_id),
          lastFocus: String(agent.last_focus || checkpoint.next_focus || '').slice(0, 1000),
          activeSeconds: Math.max(0, Number(agent.active_seconds) || 0),
          budgetWindowSeconds: Math.max(0, Number(agent.budget_window_seconds) || 0),
          checkpoint: {
            summary: String(checkpoint.summary || '').slice(0, 2000),
            nextFocus: String(checkpoint.next_focus || '').slice(0, 1000),
            evidenceBasis: String(checkpoint.evidence_basis || '').slice(0, 1000),
            stopCondition: String(checkpoint.stop_condition || '').slice(0, 1000),
            persistedFindingIds: Array.isArray(checkpoint.persisted_finding_ids)
              ? checkpoint.persisted_finding_ids.map(String).slice(0, 100)
              : [],
          },
          routeDispositions: Object.entries(agent.route_dispositions || {})
            .slice(-100)
            .map(([route, value]) => ({
              route: String(route).slice(0, 1000),
              status: String(value?.status || 'not_tested'),
              summary: String(value?.summary || '').slice(0, 500),
              turn: Math.max(0, Number(value?.turn) || 0),
            })),
          pendingDelegations: Array.isArray(agent.pending_delegations)
            ? agent.pending_delegations.slice(0, 50).map((branch) => ({
                branchId: String(branch?.branch_id || '').slice(0, 120),
                focus: String(branch?.focus || '').slice(0, 1000),
                role: String(branch?.role || 'none').slice(0, 100),
                state: String(branch?.state || 'planned').slice(0, 40),
                urls: Array.isArray(branch?.urls)
                  ? branch.urls.map((url) => String(url).slice(0, 1000)).slice(0, 50)
                  : [],
              }))
            : [],
          branchResults: Array.isArray(agent.branch_results)
            ? agent.branch_results.slice(-50).map((branch) => ({
                branchId: String(branch?.branch_id || '').slice(0, 120),
                state: String(branch?.state || '').slice(0, 40),
                focus: String(branch?.focus || '').slice(0, 1000),
                summary: String(branch?.summary || '').slice(0, 2000),
                findingIds: Array.isArray(branch?.finding_ids) ? branch.finding_ids.map(String).slice(0, 100) : [],
                requestCount: Math.max(0, Number(branch?.request_count) || 0),
              }))
            : [],
          blockers: Array.isArray(agent.blockers)
            ? agent.blockers.map((value) => String(value).slice(0, 500)).slice(-100)
            : [],
        }
      : null,
    startedAt: campaign.startedAt,
    finishedAt: campaign.finishedAt,
    updatedAt: campaign.updatedAt,
  };
}

// Shared by the route and tests: returns { status, body } for a scan's tasks.
export async function loadScanTasksResponse(scanId, client = prisma) {
  const id = typeof scanId === 'bigint' ? scanId : BigInt(scanId);
  const scan = await client.scan.findUnique({ where: { id } });
  if (!scan) return { status: 404, body: { error: 'Scan not found.' } };
  if ((scan.targetKind ?? 'repository') === 'repository') {
    return { status: 409, body: { error: 'Campaign tasks are only tracked for live web targets.' } };
  }
  const [campaign, tasks, coverageRows, grouped, byClassState, groupedTaskRows, authProfiles, agentEvents] =
    await Promise.all([
      client.webCampaign.findUnique({ where: { scanId: id } }),
      client.webTask.findMany({ where: { scanId: id }, orderBy: [{ priority: 'desc' }, { id: 'asc' }] }),
      client.webTask.findMany({
        where: { scanId: id },
        select: { state: true, vulnClass: true, input: true, result: true },
      }),
      client.webTask.groupBy({ by: ['state'], where: { scanId: id }, _count: { _all: true } }),
      client.webTask.groupBy({ by: ['vulnClass', 'state'], where: { scanId: id }, _count: { _all: true } }),
      client.webTask.findMany({ where: { scanId: id, state: 'grouped' }, select: { result: true } }),
      client.scanAuthProfile.findMany({ where: { scanId: id }, select: { label: true, role: true } }),
      typeof client.webAgentEvent?.findMany === 'function'
        ? client.webAgentEvent.findMany({ where: { scanId: id }, orderBy: { id: 'desc' }, take: 120 })
        : Promise.resolve([]),
    ]);
  agentEvents.reverse();
  const representativeIds = [
    ...new Set(
      groupedTaskRows
        .map((task) => task.result?.grouped_into)
        .filter((value) => value !== undefined && value !== null)
        .map((value) => BigInt(value))
    ),
  ];
  const representatives = representativeIds.length
    ? await client.webTask.findMany({ where: { id: { in: representativeIds } }, select: { id: true, state: true } })
    : [];
  const representativeStates = new Map(representatives.map((task) => [task.id.toString(), task.state]));
  const migratedTaskCount = grouped.find((row) => row.state === 'migrated')?._count._all || 0;
  const counts = Object.fromEntries(
    grouped.filter((row) => row.state !== 'migrated').map((row) => [row.state, row._count._all])
  );
  const taskCount =
    Object.values(counts).reduce((total, count) => total + Number(count || 0), 0) - Number(counts.grouped || 0);
  const deepCounts = {};
  const discoveryCounts = {};
  for (const row of byClassState) {
    if (row.state === 'migrated') continue;
    const destination = row.vulnClass === 'surface_discovery' ? discoveryCounts : deepCounts;
    destination[row.state] = (destination[row.state] || 0) + row._count._all;
  }
  const deepTaskCount =
    Object.values(deepCounts).reduce((total, count) => total + Number(count || 0), 0) - Number(deepCounts.grouped || 0);
  const discoveryTaskCount =
    Object.values(discoveryCounts).reduce((total, count) => total + Number(count || 0), 0) -
    Number(discoveryCounts.grouped || 0);
  const routeCoverage = {
    totalCells: 0,
    modelReportedReviewed: 0,
    modelReportedCandidates: 0,
    notTested: 0,
    blocked: 0,
  };
  for (const task of coverageRows) {
    if (task.state === 'migrated' || task.vulnClass === 'surface_discovery') continue;
    const input = task.input && typeof task.input === 'object' ? task.input : {};
    const routes =
      Array.isArray(input.candidate_routes) && input.candidate_routes.length
        ? input.candidate_routes
        : input.url
          ? [input]
          : [];
    const outcomes = Array.isArray(task.result?.route_outcomes) ? task.result.route_outcomes : [];
    const outcomeByRoute = new Map(
      outcomes.map((row) => [`${row.method} ${row.url} ${JSON.stringify([...(row.params || [])].sort())}`, row])
    );
    for (const route of routes) {
      routeCoverage.totalCells += 1;
      const key = `${route.method || 'GET'} ${String(route.url || '').split('?')[0]} ${JSON.stringify([...(route.params || [])].sort())}`;
      const outcome = outcomeByRoute.get(key);
      if (!outcome || outcome.status === 'not_tested' || task.state === 'grouped') routeCoverage.notTested += 1;
      else if (outcome.status === 'blocked') routeCoverage.blocked += 1;
      else if (outcome.status === 'candidate') routeCoverage.modelReportedCandidates += 1;
      else if (outcome.status === 'reviewed_no_lead') routeCoverage.modelReportedReviewed += 1;
      else routeCoverage.notTested += 1;
    }
  }
  const rolesByLabel = new Map(authProfiles.map((profile) => [profile.label, profile.role || profile.label]));
  const uncoveredGroupedCount = groupedTaskRows.filter((task) => {
    const representativeId = task.result?.grouped_into;
    return !['done', 'no_signal'].includes(representativeStates.get(String(representativeId)));
  }).length;
  return {
    status: 200,
    body: {
      scanId: id.toString(),
      campaign: serializeWebCampaign(campaign, scan.scopePolicy),
      agentEvents: agentEvents.map((event) => ({
        id: event.id.toString(),
        branchId: event.branchId,
        type: event.eventType,
        state: event.state,
        summary: String(event.summary || '').slice(0, 2000),
        payload: event.payload && typeof event.payload === 'object' ? event.payload : {},
        insertedAt: event.insertedAt,
      })),
      browser: {
        provider: 'playwright',
        providerState: 'active',
        boxEnabled: false,
        scopeGate: BOX_SCOPE_GATE,
        authResults: Array.isArray(campaign?.targetProfile?.auth_results) ? campaign.targetProfile.auth_results : [],
        pauseReason: campaign?.stopReason || null,
      },
      counts,
      migratedTaskCount,
      taskCount,
      deepCounts,
      deepTaskCount,
      uncoveredGroupedCount,
      discoveryCounts,
      discoveryTaskCount,
      routeCoverage,
      tasks: tasks
        .filter((task) => task.state !== 'migrated')
        .map((task) => serializeWebTask(task, rolesByLabel, representativeStates)),
    },
  };
}

// GET /api/scans/:id/tasks — Phase 2 campaign progress for a live target.
router.get('/:id/tasks', async (req, res, next) => {
  try {
    const result = await loadScanTasksResponse(req.params.id);
    res.status(result.status).json(result.body);
  } catch (e) {
    next(e);
  }
});

// GET /api/scans/:id/surface — host triage and the HTTP surface recon found.
router.get('/:id/surface', async (req, res, next) => {
  try {
    const id = BigInt(req.params.id);
    const scan = await prisma.scan.findUnique({ where: { id } });
    if (!scan) return res.status(404).json({ error: 'Scan not found.' });
    if ((scan.targetKind ?? 'repository') === 'repository') {
      return res.status(409).json({ error: 'Scan surface is only tracked for live web targets.' });
    }
    const [targets, endpoints, authProfiles, campaign] = await Promise.all([
      prisma.scanTarget.findMany({ where: { scanId: id }, orderBy: [{ state: 'asc' }, { value: 'asc' }] }),
      prisma.httpEndpoint.findMany({ where: { scanId: id }, orderBy: [{ id: 'asc' }] }),
      prisma.scanAuthProfile.findMany({ where: { scanId: id }, orderBy: { label: 'asc' } }),
      prisma.webCampaign.findUnique({ where: { scanId: id } }),
    ]);
    const policy = scan.scopePolicy ?? null;
    res.json({
      scanId: id.toString(),
      targetKind: scan.targetKind,
      targetSpec: serializeTargetSpec(scan.targetSpec),
      scopePolicy: policy,
      scopeSummary: policy ? scopeSummary(policy) : null,
      targets: targets.map(serializeScanTarget),
      endpoints: endpoints.map(serializeHttpEndpoint),
      endpointCount: endpoints.length,
      authProfiles: authProfiles.map(serializeAuthProfile),
      targetProfile: campaign?.targetProfile ?? {},
    });
  } catch (e) {
    next(e);
  }
});

// GET /api/scans/:id/evidence — captured validator evidence for live findings.
router.get('/:id/evidence', async (req, res, next) => {
  try {
    const id = BigInt(req.params.id);
    const scan = await prisma.scan.findUnique({ where: { id }, select: { id: true } });
    if (!scan) return res.status(404).json({ error: 'Scan not found.' });
    const artifacts = await prisma.pahArtifact.findMany({
      where: {
        scanId: id,
        OR: [
          { kind: 'runtime_execution', status: 'verified' },
          { kind: 'web_validation', status: { in: ['captured', 'verified'] } },
        ],
      },
      orderBy: [{ insertedAt: 'desc' }, { id: 'desc' }],
      take: 200,
    });
    const vulnerabilityIds = [
      ...new Map(
        artifacts
          .filter((artifact) => artifact.vulnerabilityId != null)
          .map((artifact) => [artifact.vulnerabilityId.toString(), artifact.vulnerabilityId])
      ).values(),
    ];
    const vulnerabilities = vulnerabilityIds.length
      ? await prisma.vulnerability.findMany({
          where: { id: { in: vulnerabilityIds } },
          select: { id: true, jsonAnswer: true, postScriptAnswer: true, pahState: true },
        })
      : [];
    const byId = new Map(vulnerabilities.map((vulnerability) => [vulnerability.id.toString(), vulnerability]));
    res.json({
      scanId: id.toString(),
      count: artifacts.length,
      artifacts: artifacts.map((artifact) =>
        serializeEvidenceArtifact(artifact, byId.get(artifact.vulnerabilityId?.toString?.() ?? '') || null)
      ),
    });
  } catch (e) {
    next(e);
  }
});

// PATCH /api/scans/:id/budget — extend configured limits for a paused live-web scan.
// Scope and host authorization remain frozen once execution starts.
router.patch('/:id/budget', async (req, res, next) => {
  try {
    const id = BigInt(req.params.id);
    const body = req.body && typeof req.body === 'object' && !Array.isArray(req.body) ? req.body : {};
    const allowedKeys = new Set(['max_total_requests', 'max_duration_seconds']);
    const unknownKeys = Object.keys(body).filter((key) => !allowedKeys.has(key));
    if (unknownKeys.length) {
      throw new ValidationError([
        { field: unknownKeys[0], message: 'Only request and duration limits can be extended after a scan starts.' },
      ]);
    }
    const result = await prisma.$transaction(async (tx) => {
      await lockScanForMutation(tx, id);
      const scan = await tx.scan.findUnique({ where: { id } });
      if (!scan) return { kind: 'not-found' };
      if ((scan.targetKind ?? 'repository') === 'repository') return { kind: 'not-web' };
      if (scan.status !== 'paused') return { kind: 'not-paused', status: scan.status };

      const scopePolicy =
        scan.scopePolicy && typeof scan.scopePolicy === 'object' && !Array.isArray(scan.scopePolicy)
          ? { ...scan.scopePolicy }
          : {};
      const changes = {};
      if (Object.prototype.hasOwnProperty.call(body, 'max_total_requests')) {
        const current = scopePolicy.max_total_requests;
        const next = Number(body.max_total_requests);
        if (!Number.isInteger(current) || !Number.isInteger(next) || next <= current || next > 10_000_000) {
          throw new ValidationError([
            {
              field: 'max_total_requests',
              message:
                'The new request ceiling must be a whole number greater than the current finite ceiling, up to 10000000.',
            },
          ]);
        }
        scopePolicy.max_total_requests = next;
        changes.max_total_requests = next;
      }
      if (Object.prototype.hasOwnProperty.call(body, 'max_duration_seconds')) {
        const current = scopePolicy.max_duration_seconds;
        const next = Number(body.max_duration_seconds);
        const campaign = await tx.webCampaign.findUnique({ where: { scanId: id } });
        const agentState = campaign?.agentState && typeof campaign.agentState === 'object' ? campaign.agentState : {};
        const elapsed = Math.max(0, Number(agentState.budget_window_seconds) || 0);
        if (
          !Number.isInteger(current) ||
          !Number.isInteger(next) ||
          next <= Math.max(current, elapsed) ||
          next > 2_592_000
        ) {
          throw new ValidationError([
            {
              field: 'max_duration_seconds',
              message:
                'The new duration ceiling must exceed the current finite ceiling and elapsed campaign time, up to 2592000 seconds.',
            },
          ]);
        }
        scopePolicy.max_duration_seconds = next;
        changes.max_duration_seconds = next;
        if (campaign) {
          const budget = campaign.budget && typeof campaign.budget === 'object' ? { ...campaign.budget } : {};
          budget.time_budget_seconds = next;
          await tx.webCampaign.update({ where: { scanId: id }, data: { budget } });
        }
      }
      if (!Object.keys(changes).length) {
        throw new ValidationError([
          { field: 'budget', message: 'Provide a higher finite request ceiling, duration ceiling, or both.' },
        ]);
      }
      await tx.scan.update({ where: { id }, data: { scopePolicy } });
      return { kind: 'updated', scopePolicy, changes };
    });
    if (result.kind === 'not-found') return res.status(404).json({ error: 'Scan not found.' });
    if (result.kind === 'not-web')
      return res.status(409).json({ error: 'Budget extensions are only supported for live web scans.' });
    if (result.kind === 'not-paused') {
      return res
        .status(409)
        .json({ error: `Only a paused scan can extend its budget; this scan is ${result.status}.` });
    }
    res.json({
      scopePolicy: result.scopePolicy,
      scopeSummary: scopeSummary(result.scopePolicy),
      changes: result.changes,
    });
  } catch (e) {
    next(e);
  }
});

// PATCH /api/scans/:id/scope — replace the scope policy before the scan starts.
router.patch('/:id/scope', async (req, res, next) => {
  try {
    const id = BigInt(req.params.id);
    const scan = await prisma.scan.findUnique({ where: { id } });
    if (!scan) return res.status(404).json({ error: 'Scan not found.' });
    if ((scan.targetKind ?? 'repository') === 'repository') {
      return res.status(409).json({ error: 'Scope policies are only supported for live web targets.' });
    }
    if (!['pending', 'queued'].includes(scan.status)) {
      return res.status(409).json({
        error: `Cannot change scope once a scan is ${scan.status}. Stop it and create a new scan instead.`,
      });
    }
    const spec = scan.targetSpec && typeof scan.targetSpec === 'object' ? scan.targetSpec : {};
    const normalized = normalizeScopePolicy(req.body, {
      entries: Array.isArray(spec.entries) ? spec.entries : [],
      startUrls: Array.isArray(spec.start_urls) ? spec.start_urls : [],
    });
    if (normalized.errors.length) throw new ValidationError(normalized.errors);

    const result = await prisma.$transaction(async (tx) => {
      // This guarded UPDATE acquires the scan row lock and makes the pending /
      // queued check atomic with replacing the scope rows. A worker cannot
      // claim the scan between the check and these writes.
      const guarded = await tx.scan.updateMany({
        where: { id, targetKind: { not: 'repository' }, status: { in: ['pending', 'queued'] } },
        data: { scopePolicy: normalized.policy },
      });
      if (guarded.count !== 1) return { conflict: true };
      const row = await tx.scan.findUnique({ where: { id } });
      await tx.scanTarget.deleteMany({ where: { scanId: id } });
      if (normalized.policy.hosts.length) {
        await tx.scanTarget.createMany({
          data: normalized.policy.hosts.map((host) => ({
            scanId: id,
            value: host.value,
            state: host.state,
            source: host.source,
          })),
          skipDuplicates: true,
        });
      }
      return { row };
    });
    if (result.conflict) {
      return res.status(409).json({ error: 'The scan started while scope was being updated. Scope is now locked.' });
    }
    const updated = result.row;
    res.json({
      scopePolicy: updated.scopePolicy,
      scopeSummary: scopeSummary(updated.scopePolicy),
      targets: (await prisma.scanTarget.findMany({ where: { scanId: id }, orderBy: { value: 'asc' } })).map(
        serializeScanTarget
      ),
    });
  } catch (e) {
    next(e);
  }
});

// PUT /api/scans/:id/auth-profiles — replace profile metadata before a scan starts,
// while it is paused on an auth gap, or on a partial result that needs more coverage.
// Secret files are provisioned on the engine host and never pass through this route.
router.put('/:id/auth-profiles', async (req, res, next) => {
  try {
    const id = BigInt(req.params.id);
    const scan = await prisma.scan.findUnique({ where: { id } });
    if (!scan) return res.status(404).json({ error: 'Scan not found.' });
    if ((scan.targetKind ?? 'repository') === 'repository') {
      return res.status(409).json({ error: 'Auth profiles are only supported for live web targets.' });
    }
    const campaign = ['paused', 'completed'].includes(scan.status)
      ? await prisma.webCampaign.findUnique({
          where: { scanId: id },
          select: { state: true, stopReason: true, targetProfile: true },
        })
      : null;
    const pausedForAuth = scan.status === 'paused' && campaign?.stopReason === 'coverage_gaps';
    const completedPartial =
      scan.status === 'completed' &&
      campaign?.state === 'completed' &&
      campaign?.targetProfile?.coverage_outcome === 'partial';
    if (!['pending', 'queued'].includes(scan.status) && !pausedForAuth && !completedPartial) {
      return res.status(409).json({
        error: `Cannot change auth profiles while a scan is ${scan.status}, unless its web coverage is partial.`,
      });
    }

    const errors = [];
    const profiles = normalizeAuthProfiles(
      req.body?.auth_profiles ?? req.body?.authProfiles,
      (field, message) => errors.push({ field, message }),
      { allowIds: true }
    );
    if (errors.length) throw new ValidationError(errors);

    const result = await prisma.$transaction(async (tx) => {
      // Lock the parent scan and recheck its state in the same transaction as
      // the profile replacement. The worker's claim UPDATE must wait for this
      // transaction to finish.
      const guarded = await tx.scan.updateMany({
        where: {
          id,
          targetKind: { not: 'repository' },
          status: { in: completedPartial ? ['completed'] : ['pending', 'queued', 'paused'] },
        },
        data: { updatedAt: new Date() },
      });
      if (guarded.count !== 1) return { conflict: true };

      const existing = await tx.scanAuthProfile.findMany({ where: { scanId: id } });
      const mailboxIds = [...new Set(profiles.map((profile) => profile.mailboxConnectionId).filter(Boolean))];
      const mailboxes = mailboxIds.length
        ? await tx.webMailboxConnection.findMany({
            where: { id: { in: mailboxIds.map((mailboxId) => BigInt(mailboxId)) } },
            select: { id: true, status: true },
          })
        : [];
      const foundMailboxIds = new Set(mailboxes.map((mailbox) => mailbox.id.toString()));
      if (mailboxIds.some((mailboxId) => !foundMailboxIds.has(mailboxId))) return { invalidMailbox: true };
      if (mailboxes.some((mailbox) => mailbox.status !== 'ready')) return { unreadyMailbox: true };
      const byLabel = new Map(existing.map((profile) => [profile.label.toLowerCase(), profile]));
      const byId = new Map(existing.map((profile) => [profile.id.toString(), profile]));
      const resolved = profiles.map((profile) => ({
        profile,
        current: profile.id ? byId.get(profile.id) : byLabel.get(profile.label.toLowerCase()),
      }));
      const invalidId = resolved.find(({ profile, current }) => profile.id && !current);
      if (invalidId) return { invalidId: invalidId.profile.id };

      const keptIds = new Set(resolved.filter(({ current }) => current).map(({ current }) => current.id.toString()));
      const removed = existing.filter((profile) => !keptIds.has(profile.id.toString())).map((profile) => profile.id);
      if (removed.length) await tx.scanAuthProfile.deleteMany({ where: { id: { in: removed } } });

      // Move renamed rows through unique temporary labels first so simultaneous
      // swaps (for example, admin <-> analyst) do not collide with the
      // (scan_id, label) constraint.
      const desiredLabels = new Set(profiles.map((profile) => profile.label.toLowerCase()));
      for (const { profile, current } of resolved) {
        if (!current || current.label === profile.label) continue;
        let temporaryLabel = `__kritt_tmp_${current.id}`;
        let suffix = 0;
        while (desiredLabels.has(temporaryLabel.toLowerCase())) {
          suffix += 1;
          temporaryLabel = `__kritt_tmp_${current.id}_${suffix}`;
        }
        await tx.scanAuthProfile.update({ where: { id: current.id }, data: { label: temporaryLabel } });
      }

      for (const { profile, current } of resolved) {
        if (!current) {
          const newProfile = { ...profile };
          delete newProfile.id;
          await tx.scanAuthProfile.create({
            data: {
              scanId: id,
              ...newProfile,
              mailboxConnectionId: profile.mailboxConnectionId ? BigInt(profile.mailboxConnectionId) : null,
            },
          });
          continue;
        }
        const unchanged =
          current.kind === profile.kind &&
          current.role === profile.role &&
          current.secretRef === profile.secretRef &&
          String(current.mailboxConnectionId ?? '') === String(profile.mailboxConnectionId ?? '');
        await tx.scanAuthProfile.update({
          where: { id: current.id },
          // A label is only a name; status remains valid when that is the sole
          // change. Changing credentials metadata invalidates the last check.
          data: unchanged
            ? {
                label: profile.label,
                kind: profile.kind,
                role: profile.role,
                secretRef: profile.secretRef,
                mailboxConnectionId: profile.mailboxConnectionId ? BigInt(profile.mailboxConnectionId) : null,
              }
            : {
                label: profile.label,
                kind: profile.kind,
                role: profile.role,
                secretRef: profile.secretRef,
                mailboxConnectionId: profile.mailboxConnectionId ? BigInt(profile.mailboxConnectionId) : null,
                status: 'missing',
                lastError: null,
              },
        });
      }
      if (completedPartial || pausedForAuth) {
        const blockedTasks = await tx.webTask.findMany({
          where: { scanId: id, state: { in: ['blocked_by_policy', 'skipped'] } },
          select: { id: true, result: true },
        });
        const authTaskIds = blockedTasks
          .filter((task) =>
            [
              'auth_profile_unready',
              'auth_login_unconfirmed',
              'authenticated_session_unavailable',
              'auth_transport_unavailable',
            ].includes(task.result?.diagnostic?.code)
          )
          .map((task) => task.id);
        if (authTaskIds.length) {
          await tx.webTask.updateMany({
            where: { id: { in: authTaskIds }, state: { in: ['blocked_by_policy', 'skipped'] } },
            data: { state: 'pending', summary: 'requeued after auth profile update', result: null },
          });
        }
        await tx.scan.update({
          where: { id },
          data: { status: 'pending', lastResumedAt: new Date() },
        });
        const targetProfile =
          campaign?.targetProfile &&
          typeof campaign.targetProfile === 'object' &&
          !Array.isArray(campaign.targetProfile)
            ? campaign.targetProfile
            : {};
        await tx.webCampaign.update({
          where: { scanId: id },
          data: {
            state: 'pending',
            phase: 'coordinate',
            stopReason: null,
            startedAt: null,
            finishedAt: null,
            targetProfile: {
              ...targetProfile,
              mailbox_preflight_complete: false,
              force_discovery_on_resume: true,
              coverage_outcome: 'partial',
            },
          },
        });
      }
      return { profiles: await tx.scanAuthProfile.findMany({ where: { scanId: id }, orderBy: { label: 'asc' } }) };
    });

    if (result.conflict) {
      return res
        .status(409)
        .json({ error: 'The scan started while auth profiles were being updated. Profiles are now locked.' });
    }
    if (result.invalidId) {
      return res.status(400).json({ error: 'An auth profile id does not belong to this scan.' });
    }
    if (result.invalidMailbox) {
      return res.status(400).json({ error: 'A selected mailbox connection does not exist.' });
    }
    if (result.unreadyMailbox) {
      return res.status(409).json({ error: 'Check every selected mailbox connection before starting this scan.' });
    }
    res.json({ authProfiles: result.profiles.map(serializeAuthProfile) });
  } catch (e) {
    next(e);
  }
});

// PATCH /api/scans/:id — update status and/or runtime settings.
router.patch('/:id', async (req, res, next) => {
  try {
    const id = BigInt(req.params.id);
    const body = req.body || {};
    if (body.status === 'pending') {
      const current = await prisma.scan.findUnique({
        where: { id },
        select: { status: true, targetKind: true },
      });
      if (
        ['paused', 'stopped'].includes(current?.status) &&
        current.targetKind &&
        WEB_TARGET_KINDS.includes(current.targetKind)
      ) {
        await publishWebScanStopSignal(id, current.status);
        const active = await waitForWebScanLeasesToClear(id);
        if (active > 0) {
          return res.status(409).json({
            error: `The engine is still cancelling ${active} stopped Web2 operation(s). Resume after cancellation finishes.`,
          });
        }
        const signalPath = webScanStopSignalPath(id);
        if (signalPath) await rm(signalPath, { force: true });
      }
    }
    const result = await prisma.$transaction((tx) => patchScanIfPresent(tx, id, body));
    if (result.kind === 'not-found') return res.status(404).json({ error: 'Scan not found.' });
    const scan = result.scan;

    let stopSignalError = null;
    let stopSignalPublished = true;
    if (
      scan.targetKind &&
      WEB_TARGET_KINDS.includes(scan.targetKind) &&
      (body.status === 'paused' || body.status === 'stopped')
    ) {
      try {
        stopSignalPublished = await publishWebScanStopSignal(id, body.status);
      } catch (signalError) {
        stopSignalError = signalError;
        console.error(`[SCAN] Could not publish stop signal for Web2 scan ${id}:`, signalError);
      }
    }

    let activeWebOperations = 0;
    if (
      scan.targetKind &&
      WEB_TARGET_KINDS.includes(scan.targetKind) &&
      (body.status === 'paused' || body.status === 'stopped')
    ) {
      activeWebOperations = await waitForWebScanLeasesToClear(id);
      if (activeWebOperations === 0) await markWebScanWorkersDrained(id, body.status);
    }

    // Auto-promote PAH findings when scan enters post_processing or completed.
    if (scan.status === 'post_processing' || scan.status === 'completed') {
      autoPromoteAllPending(scan.id).catch((err) =>
        console.error(`[PAH] auto-promote error for scan ${scan.id}:`, err)
      );
    }

    const response = await assembleScan(scan);
    if (body.status === 'paused' || body.status === 'stopped') {
      response.stopProgress = {
        state: activeWebOperations > 0 ? 'cancelling' : 'idle',
        activeOperations: activeWebOperations,
        signalPublished: stopSignalPublished && !stopSignalError,
      };
    }
    res.status(activeWebOperations > 0 ? 202 : 200).json(response);
  } catch (e) {
    next(e);
  }
});

// DELETE /api/scans/:id
router.delete('/:id', async (req, res, next) => {
  try {
    const id = BigInt(req.params.id);
    let result = await prisma.$transaction((tx) => deleteScanIfSafe(tx, id));
    if (result.kind === 'in-use' && result.activeLeaseCount > 0) {
      const remaining = await waitForWebScanLeasesToClear(id);
      if (remaining === 0) result = await prisma.$transaction((tx) => deleteScanIfSafe(tx, id));
      else result = { ...result, activeLeaseCount: remaining };
    }
    if (result.kind === 'not-found') return res.status(404).json({ error: 'Scan not found.' });
    if (result.kind === 'not-terminal') {
      return res.status(409).json({
        error: `Cannot delete a ${result.status} scan. Stop it and wait for active work to finish first.`,
      });
    }
    if (result.kind === 'in-use') {
      const detail = result.activeLeaseCount
        ? `The engine is still cancelling ${result.activeLeaseCount} active Web2 operation(s). Retry when cancellation finishes.`
        : 'The engine still has active work for this scan.';
      return res.status(409).json({ error: detail });
    }
    const controlDir = webScanStopSignalPath(id);
    if (controlDir) {
      try {
        await rm(path.dirname(controlDir), { recursive: true, force: true });
      } catch (cleanupError) {
        console.error(`[SCAN] Could not remove stop control for deleted Web2 scan ${id}:`, cleanupError);
      }
    }
    const dataRoot = process.env.OPEN_KRITT_ENGINE_DATA_DIR;
    if (dataRoot) {
      await rm(path.join(path.resolve(dataRoot), 'scan-request-headers', `${id}.json`), { force: true }).catch(
        (cleanupError) => {
          console.error(`[SCAN] Could not remove private request headers for deleted scan ${id}:`, cleanupError);
        }
      );
      await rm(path.join(path.resolve(dataRoot), 'request-budget-ledgers', id.toString()), {
        recursive: true,
        force: true,
      }).catch((cleanupError) => {
        console.error(`[SCAN] Could not remove request budget ledger for deleted scan ${id}:`, cleanupError);
      });
    }
    res.status(204).end();
  } catch (e) {
    next(e);
  }
});

export default router;
