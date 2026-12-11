import { createHash } from 'node:crypto';
import { prisma } from '../db.js';
import { isProtectedUrl, scopeHostState } from './webScope.js';

const LIVE_TARGETS = new Set(['web_app', 'domain', 'domain_list']);
const SAFE_WEB_VALIDATORS = new Set([
  'open_redirect',
  'xss',
  'sqli',
  'ssrf',
  'idor',
  'access_control',
  'broken_function_authorization',
  'broken_object_property_authorization',
]);
const CONTROLLED_OBJECT_CLASSES = new Set([
  'idor',
  'access_control',
  'broken_function_authorization',
  'broken_object_property_authorization',
]);
const CASE_STATUSES = new Set(['pending', 'running', 'paused', 'completed', 'blocked', 'cancelled', 'failed']);
const STEP_STATUSES = new Set(['planned', 'attempted', 'confirmed', 'refuted', 'blocked', 'not_tested']);

function stable(value) {
  if (Array.isArray(value)) return value.map(stable);
  if (value && typeof value === 'object') {
    return Object.fromEntries(
      Object.keys(value)
        .sort()
        .map((key) => [key, stable(value[key])])
    );
  }
  return value;
}

export function scopeDigest(scope) {
  return createHash('sha256')
    .update(JSON.stringify(stable(scope ?? {})))
    .digest('hex');
}

function findingClass(finding) {
  return String(finding?.vuln_class || finding?.vulnerability_type || finding?.type || '')
    .trim()
    .toLowerCase();
}

function targetUrl(finding) {
  return String(finding?.url || finding?.location || '').trim();
}

function findingShape(finding) {
  return {
    title: String(finding?.title || ''),
    vulnClass: findingClass(finding),
    method: String(finding?.method || 'GET').toUpperCase(),
    parameter: String(finding?.parameter || ''),
    severity: finding?.severity || finding?.impact || null,
  };
}

export function buildSteps(finding, profileLabels, controlledObject) {
  const vulnClass = findingClass(finding);
  const method = String(finding?.method || 'GET').toUpperCase();
  const parameter = String(finding?.parameter || '').trim();
  const url = targetUrl(finding);
  const host = (() => {
    try {
      return new URL(url).hostname.toLowerCase();
    } catch {
      return '';
    }
  })();
  const route = (() => {
    try {
      return new URL(url).pathname || '/';
    } catch {
      return '';
    }
  })();
  const basis = [
    { source: 'finding', fields: ['title', 'url', 'method', 'parameter', 'validation', 'validation_detail'] },
  ];
  const comparisonLabels = controlledObject
    ? [
        controlledObject.attackerLabel,
        ...profileLabels.filter(
          (label) => label !== controlledObject.ownerLabel && label !== controlledObject.attackerLabel
        ),
      ].filter((label, index, labels) => Boolean(label) && labels.indexOf(label) === index)
    : [null];
  const comparisons = comparisonLabels.length ? comparisonLabels : [null];
  const steps = comparisons.map((attackerLabel, index) => {
    const roleComparison = controlledObject ? { ...controlledObject, attackerLabel } : null;
    const slug =
      index === 0 ? 'reproduce' : `role-${createHash('sha256').update(attackerLabel).digest('hex').slice(0, 12)}`;
    return {
      ordinal: index,
      slug,
      title: index === 0 ? 'Reproduce the reported behavior' : `Compare access for ${attackerLabel}`,
      question:
        index === 0
          ? 'Does the reported behavior still reproduce with the same bounded validator and pinned test identity?'
          : `Does configured identity ${attackerLabel} receive the synthetic marker from the owner-controlled test object?`,
      evidenceBasis: basis,
      expectedImpact: String(finding?.impact || finding?.severity || 'Unrated; assess only after reproduced evidence.'),
      requiredIdentity: roleComparison
        ? `${roleComparison.ownerLabel} → ${roleComparison.attackerLabel}`
        : String(finding?.auth_profile || 'none'),
      safeOperation: {
        type: 'deterministic_web_replay',
        vulnClass,
        method,
        requiresScopeProxy: true,
        ...(roleComparison ? { controlledObject: roleComparison } : {}),
      },
      stopCondition:
        index === 0
          ? 'Stop follow-up role comparisons if the original claim is not confirmed; otherwise test only pinned identities and this synthetic object marker.'
          : 'Stop this branch on a missing identity, out-of-scope request, or a decisive deny; do not access other objects or accounts.',
      status: 'planned',
      reason: null,
    };
  });

  let notTestedReason = null;
  if (!SAFE_WEB_VALIDATORS.has(vulnClass)) {
    notTestedReason = `No safe deterministic replay is implemented for ${vulnClass || 'this finding class'}.`;
  } else if (method !== 'GET' || (!parameter && !controlledObject)) {
    notTestedReason =
      'The deterministic replay supports GET findings with a named query parameter or the exact configured controlled-object route; it will not rewrite or infer request bodies.';
  }

  if (CONTROLLED_OBJECT_CLASSES.has(vulnClass) && !controlledObject) {
    notTestedReason =
      'Response similarity is not proof; provide a test-owned object marker and owner identity before replay.';
  }
  if (vulnClass === 'broken_object_property_authorization' && controlledObject && !controlledObject.propertyName) {
    notTestedReason = 'Property-level replay needs the exact JSON property path containing the synthetic marker.';
  }
  if (notTestedReason) {
    if (!CONTROLLED_OBJECT_CLASSES.has(vulnClass)) {
      for (const step of steps) {
        step.title = 'Investigate the candidate with a read-only main-agent follow-up';
        step.question =
          'Inspect the same in-scope workflow using read-only requests. Do not submit the original form or change target state.';
        step.requiredIdentity = 'none';
        step.safeOperation = {
          type: 'main_agent_followup',
          execution: 'scan_main_agent',
          readOnly: true,
          evidenceBasis: 'Original candidate evidence and validator outcome',
        };
        step.status = 'planned';
        step.reason = null;
      }
    } else {
      for (const step of steps) {
        step.status = 'not_tested';
        step.reason = notTestedReason;
      }
    }
  }

  return { steps, target: { host, route, method: String(finding?.method || 'GET').toUpperCase() } };
}

function displaySafeOperation(operation) {
  if (!operation || typeof operation !== 'object') return operation;
  const controlled = operation.controlledObject;
  if (!controlled || typeof controlled !== 'object') return operation;
  const { responseMarker, ...safeControlled } = controlled;
  return {
    ...operation,
    controlledObject: { ...safeControlled, markerConfigured: Boolean(responseMarker) },
  };
}

export function serializeEscalationCase(record) {
  const steps = record.steps || [];
  return {
    id: record.id.toString(),
    scanId: record.scanId.toString(),
    vulnerabilityId: record.vulnerabilityId.toString(),
    status: record.status,
    phase: record.phase,
    frozenScope: record.frozenScope,
    scopeSha256: record.scopeSha256,
    targetSnapshot: record.targetSnapshot,
    modelSnapshot: record.modelSnapshot || {},
    identityLabels: record.identityLabels || [],
    identitySnapshot: record.identitySnapshot || [],
    originalEvidenceIds: (record.originalEvidenceIds || []).map(String),
    budget: record.budget || {},
    counters: record.counters || {},
    technicalSeverity: record.technicalSeverity || null,
    programEligibility: record.programEligibility || 'unknown',
    submissionReadiness: record.submissionReadiness || 'not_ready',
    reviewerAssessment: record.reviewerAssessment || null,
    stopReason: record.stopReason || null,
    startedAt: record.startedAt,
    finishedAt: record.finishedAt || null,
    insertedAt: record.insertedAt,
    updatedAt: record.updatedAt,
    steps: steps.map((step) => ({
      id: step.id.toString(),
      ordinal: step.ordinal,
      slug: step.slug,
      title: step.title,
      question: step.question,
      evidenceBasis: step.evidenceBasis || [],
      expectedImpact: step.expectedImpact || null,
      requiredIdentity: step.requiredIdentity || null,
      safeOperation: displaySafeOperation(step.safeOperation),
      stopCondition: step.stopCondition,
      status: step.status,
      attemptCount: step.attemptCount,
      reason: step.reason || null,
      result: step.result || null,
      evidenceIds: (step.evidenceIds || []).map(String),
      startedAt: step.startedAt,
      finishedAt: step.finishedAt || null,
    })),
  };
}

export async function createFindingEscalationCase(vulnerabilityId, options = {}) {
  const vulnerability = await prisma.vulnerability.findUnique({ where: { id: vulnerabilityId } });
  if (!vulnerability) return { error: 'Finding not found.' };
  const scan = await prisma.scan.findUnique({ where: { id: vulnerability.scanId } });
  if (!scan) return { error: 'The finding scan no longer exists.' };
  if (!LIVE_TARGETS.has(scan.targetKind))
    return { error: 'Super Triager web escalation currently requires a live web/domain scan.' };

  const finding =
    vulnerability.jsonAnswer && typeof vulnerability.jsonAnswer === 'object' ? vulnerability.jsonAnswer : {};
  const findingTitle = String(finding.title || finding.summary || '').trim();
  const findingEvidence = String(finding.description || finding.explanation || finding.evidence || '').trim();
  const sourceTask = finding.source_task && typeof finding.source_task === 'object' ? finding.source_task : null;
  if (
    !findingTitle ||
    !findingEvidence ||
    (finding.source === 'web_campaign' && (!sourceTask?.id || !sourceTask?.vulnerability_class))
  ) {
    return {
      error:
        'This candidate record is incomplete and cannot be escalated safely. It needs a title, explanation or evidence, and web campaign task provenance; rerun the task to capture those fields.',
    };
  }
  const url = targetUrl(finding);
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    return { error: 'Finding has no valid HTTP(S) target URL to replay.' };
  }
  if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password) {
    return { error: 'Only credential-free HTTP and HTTPS findings can be replayed.' };
  }
  const scope = scan.scopePolicy && typeof scan.scopePolicy === 'object' ? scan.scopePolicy : {};
  if (scopeHostState(scope, parsed.hostname) !== 'attackable' || isProtectedUrl(scope, url)) {
    return { error: 'Finding URL is not attackable under the scan’s frozen scope.' };
  }

  const campaign = await prisma.webCampaign.findUnique({
    where: { scanId: scan.id },
    select: { budget: true, targetProfile: true },
  });
  const targetProfile =
    campaign?.targetProfile && typeof campaign.targetProfile === 'object' ? campaign.targetProfile : {};
  const authenticatedLabels = new Set(
    (Array.isArray(targetProfile.auth_results) ? targetProfile.auth_results : [])
      .filter((result) => result && result.status === 'authenticated')
      .map((result) => String(result.label || ''))
  );
  const profiles = await prisma.scanAuthProfile.findMany({
    where: { scanId: scan.id, status: 'ready' },
    select: { label: true, role: true, kind: true },
    orderBy: [{ id: 'asc' }],
  });
  const usableProfiles = profiles.filter(
    (profile) => profile.kind !== 'form' || authenticatedLabels.has(String(profile.label || ''))
  );
  const profileLabels = usableProfiles.map((profile) => profile.label).filter(Boolean);
  let controlledObject = null;
  if (CONTROLLED_OBJECT_CLASSES.has(findingClass(finding))) {
    const submitted =
      options.controlledObject && typeof options.controlledObject === 'object' ? options.controlledObject : {};
    const ownerLabel = String(submitted.ownerLabel || '');
    const attackerLabel = String(submitted.attackerLabel || '');
    const responseMarker = String(submitted.responseMarker || '').trim();
    const propertyName = String(submitted.propertyName || '').trim();
    const hasControlledObject = Boolean(options.controlledObject && typeof options.controlledObject === 'object');
    const propertyNameValid =
      findingClass(finding) !== 'broken_object_property_authorization' ||
      (propertyName.length > 0 && propertyName.length <= 100 && /^[A-Za-z0-9_$.-]+$/.test(propertyName));
    const controlledObjectValid =
      ownerLabel &&
      attackerLabel &&
      ownerLabel !== attackerLabel &&
      profileLabels.includes(ownerLabel) &&
      profileLabels.includes(attackerLabel) &&
      responseMarker.length >= 8 &&
      responseMarker.length <= 200 &&
      !/[\r\n\0]/.test(responseMarker) &&
      propertyNameValid;
    if (hasControlledObject && !controlledObjectValid) {
      return {
        error:
          findingClass(finding) === 'broken_object_property_authorization'
            ? 'Choose two ready test identities, provide an 8–200 character marker, and name the exact JSON property path.'
            : 'Choose two different ready test identities and provide an 8–200 character synthetic marker.',
      };
    }
    if (controlledObjectValid) {
      controlledObject = {
        ownerLabel,
        attackerLabel,
        responseMarker,
        ...(propertyName ? { propertyName } : {}),
        provenance: 'operator_supplied_test_canary',
      };
    }
  }
  const plan = buildSteps(finding, profileLabels, controlledObject);
  const artifacts = await prisma.pahArtifact.findMany({
    where: { scanId: scan.id, vulnerabilityId: vulnerability.id },
    select: { id: true },
    orderBy: [{ insertedAt: 'asc' }],
  });
  const budget = { policy: 'evidence-driven; no request-count or wall-clock campaign ceiling' };
  let reused = false;
  const created = await prisma.$transaction(async (tx) => {
    const lock =
      await tx.$queryRaw`SELECT pg_try_advisory_xact_lock(872219001, ${Number(vulnerability.id % 2147483647n)}) AS acquired`;
    if (!lock?.[0]?.acquired) return null;
    const active = await tx.findingEscalationCase.findFirst({
      where: { vulnerabilityId: vulnerability.id, status: { in: ['pending', 'running', 'paused'] } },
      include: { steps: { orderBy: [{ ordinal: 'asc' }] } },
      orderBy: [{ insertedAt: 'desc' }],
    });
    if (active) {
      reused = true;
      if (controlledObject) {
        if (!['pending', 'paused'].includes(active.status)) {
          return { error: 'Pause the running Super Triager case before attaching the controlled test object.' };
        }
        if (active.steps.some((step) => step.attemptCount > 0 || ['attempted', 'confirmed'].includes(step.status))) {
          return {
            error:
              'This case already attempted a branch; start a new escalation to use a different controlled test object.',
          };
        }
        for (const step of plan.steps) {
          const data = {
            ordinal: step.ordinal,
            title: step.title,
            question: step.question,
            evidenceBasis: step.evidenceBasis,
            expectedImpact: step.expectedImpact,
            requiredIdentity: step.requiredIdentity,
            safeOperation: step.safeOperation,
            stopCondition: step.stopCondition,
            status: step.status,
            reason: step.reason,
            attemptCount: 0,
            result: null,
            evidenceIds: [],
            startedAt: null,
            finishedAt: null,
          };
          await tx.findingEscalationStep.upsert({
            where: { caseId_slug: { caseId: active.id, slug: step.slug } },
            create: { caseId: active.id, slug: step.slug, ...data },
            update: data,
          });
        }
        return tx.findingEscalationCase.update({
          where: { id: active.id },
          data: {
            status: 'pending',
            phase: 'reproduce',
            stopReason: null,
            finishedAt: null,
            lastResumedAt: null,
            identityLabels: profileLabels,
            identitySnapshot: usableProfiles.map((profile) => ({
              label: profile.label,
              role: profile.role || null,
              kind: profile.kind || null,
            })),
          },
          include: { steps: { orderBy: [{ ordinal: 'asc' }] } },
        });
      }
      return active;
    }
    return tx.findingEscalationCase.create({
      data: {
        scanId: scan.id,
        vulnerabilityId: vulnerability.id,
        status: 'pending',
        phase: 'reproduce',
        frozenScope: scope,
        scopeSha256: scopeDigest(scope),
        targetSnapshot: {
          targetKind: scan.targetKind,
          host: plan.target.host,
          route: plan.target.route,
          method: plan.target.method,
          urlSha256: createHash('sha256').update(url).digest('hex'),
          findingSha256: scopeDigest(findingShape(finding)),
          capturedAt: new Date().toISOString(),
        },
        modelSnapshot: {
          model: scan.model || null,
          provider: scan.modelProvider || null,
          harness: scan.harness || null,
          thinkingEffort: scan.thinkingEffort || null,
        },
        identityLabels: profileLabels,
        identitySnapshot: usableProfiles.map((profile) => ({
          label: profile.label,
          role: profile.role || null,
          kind: profile.kind || null,
        })),
        originalEvidenceIds: [
          ...artifacts.map((artifact) => artifact.id.toString()),
          ...(String(finding.evidence_artifact?.scan_artifact_id || '').match(/^\d+$/)
            ? [`scan-artifact:${finding.evidence_artifact.scan_artifact_id}`]
            : []),
        ],
        budget,
        counters: { requests: 0, branchesAttempted: 0, agentFollowups: 0, modelCalls: 0, activeSeconds: 0 },
        technicalSeverity: finding.severity || finding.impact || null,
        programEligibility: 'unknown',
        submissionReadiness: 'not_ready',
        stopReason: null,
        finishedAt: null,
        steps: { create: plan.steps },
      },
      include: { steps: { orderBy: [{ ordinal: 'asc' }] } },
    });
  });
  if (!created) return { error: 'A Super Triager case is being created for this finding. Refresh and try again.' };
  if (created.error) return created;
  return { case: serializeEscalationCase(created), reused };
}

export async function getFindingEscalationCase(caseId) {
  const record = await prisma.findingEscalationCase.findUnique({
    where: { id: caseId },
    include: { steps: { orderBy: [{ ordinal: 'asc' }] } },
  });
  return record ? serializeEscalationCase(record) : null;
}

export async function listFindingEscalationCases(vulnerabilityId) {
  const records = await prisma.findingEscalationCase.findMany({
    where: { vulnerabilityId },
    include: { steps: { orderBy: [{ ordinal: 'asc' }] } },
    orderBy: [{ insertedAt: 'desc' }],
    take: 20,
  });
  return records.map(serializeEscalationCase);
}

export async function controlFindingEscalationCase(caseId, action, _options = {}) {
  if (!['pause', 'resume', 'cancel'].includes(action)) return { error: 'Unsupported case action.' };
  return prisma.$transaction(async (tx) => {
    const locked = await tx.$queryRaw`SELECT id FROM public.finding_escalation_cases WHERE id = ${caseId} FOR UPDATE`;
    if (!Array.isArray(locked) || locked.length === 0) return { error: 'Escalation case not found.' };
    const current = await tx.findingEscalationCase.findUnique({
      where: { id: caseId },
      include: { steps: { orderBy: [{ ordinal: 'asc' }] } },
    });
    if (!current) return { error: 'Escalation case not found.' };

    let data;
    if (action === 'pause') {
      if (!['pending', 'running'].includes(current.status)) return { error: `Cannot pause a ${current.status} case.` };
      const counters = { ...(current.counters || {}) };
      if (current.lastResumedAt) {
        counters.activeSeconds =
          Number(counters.activeSeconds || 0) + Math.max(0, (Date.now() - current.lastResumedAt.getTime()) / 1000);
      }
      data = { status: 'paused', stopReason: 'operator_paused', finishedAt: null, lastResumedAt: null, counters };
    } else if (action === 'cancel') {
      if (['completed', 'cancelled', 'failed'].includes(current.status))
        return { error: `Cannot cancel a ${current.status} case.` };
      const counters = { ...(current.counters || {}) };
      if (current.lastResumedAt) {
        counters.activeSeconds =
          Number(counters.activeSeconds || 0) + Math.max(0, (Date.now() - current.lastResumedAt.getTime()) / 1000);
      }
      data = {
        status: 'cancelled',
        stopReason: 'operator_cancelled',
        finishedAt: new Date(),
        lastResumedAt: null,
        counters,
      };
    } else {
      if (!['paused', 'blocked'].includes(current.status)) return { error: `Cannot resume a ${current.status} case.` };
      if (
        current.stopReason &&
        ![
          'operator_paused',
          'request_budget',
          'wall_clock_budget',
          'agent_followup_budget',
          'branch_budget',
          'worker_interrupted',
          'reviewer_unavailable',
          'main_agent_retryable_error',
        ].includes(current.stopReason)
      ) {
        return { error: `This case stopped because ${current.stopReason}; resolve that blocker before resuming.` };
      }
      data = {
        status: 'pending',
        stopReason: null,
        finishedAt: null,
        lastResumedAt: null,
        budget: { policy: 'evidence-driven; no request-count or wall-clock campaign ceiling' },
        ...(['reviewer_unavailable', 'agent_followup_budget', 'branch_budget', 'main_agent_retryable_error'].includes(
          current.stopReason
        )
          ? { reviewerAssessment: null }
          : {}),
      };
    }

    const updated = await tx.findingEscalationCase.update({ where: { id: caseId }, data });
    if (action === 'cancel') {
      await tx.findingEscalationStep.updateMany({
        where: { caseId, status: { in: ['planned', 'attempted'] } },
        data: { status: 'not_tested', reason: 'Case cancelled by the operator.', finishedAt: new Date() },
      });
    } else if (action === 'resume') {
      await tx.findingEscalationStep.updateMany({
        where: { caseId, status: 'attempted', finishedAt: null },
        data: {
          status: 'planned',
          reason: 'Resuming an interrupted attempt; the prior request outcome was not recorded.',
          startedAt: null,
        },
      });
    }
    const refreshed = await tx.findingEscalationCase.findUnique({
      where: { id: updated.id },
      include: { steps: { orderBy: [{ ordinal: 'asc' }] } },
    });
    return { case: serializeEscalationCase(refreshed) };
  });
}

export function isEscalationStatus(value) {
  return CASE_STATUSES.has(value) || STEP_STATUSES.has(value);
}
