import { createHash } from 'node:crypto';
import { Router } from 'express';
import { prisma } from '../db.js';
import {
  validateChainArtifact,
  validatePahArtifact,
  validatePahTransition,
  validateWebValidationArtifact,
} from '../lib/pahStateMachine.js';
import { autoPromoteAllPending } from '../lib/pahAutoPromote.js';
import { verifyCampaignIntegrity, generateIntegrityReport } from '../lib/pahSnapshotIntegrity.js';
import { getPendingVerifications, getVerificationHistory } from '../lib/pahIndependentVerify.js';
import { composeChains, saveProposedChain } from '../lib/pahChainComposer.js';
import {
  validateNarrowScope,
  createNarrowWorkflow,
  cleanupPrivateWorkspace,
} from '../lib/pahNarrowWorkflows.js';
import {
  createBenchmarkCase,
  completeBenchmarkRun,
  getBenchmarkLeaderboard,
  getBenchmarkTrends,
} from '../lib/pahPrivateBenchmark.js';
import { analyzeScanForImprovements, assessMaturity, getImprovementHistory } from '../lib/pahSelfImprovement.js';
import {
  createTrustedArtifact,
  verifyArtifactIntegrity,
  getChainOfCustody,
  verifyVulnerabilityArtifacts,
} from '../lib/pahTrustedArtifacts.js';
import { validateProductionExploit, checkProtectionBypasses, generateExecutionPlan } from '../lib/pahProductionFork.js';
import {
  indexFinding,
  retrieveSimilarFindings,
  getScanRecommendations,
  getLearningSummary,
} from '../lib/pahCrossScanLearning.js';
import { scopeHostState, isProtectedUrl } from '../lib/webScope.js';
import {
  controlFindingEscalationCase,
  createFindingEscalationCase,
  getFindingEscalationCase,
  listFindingEscalationCases,
} from '../lib/pahEscalation.js';

const router = Router();

// ── Serialization helpers ────────────────────────────────────────────────────

function serializePahCampaign(campaign, options = {}) {
  const { targetCount, chainCount, findingCount, artifactCount, coverage } = options;
  return {
    id: campaign.id.toString(),
    scanId: campaign.scanId.toString(),
    mode: campaign.mode,
    status: campaign.status,
    config: campaign.config || {},
    coverageBacklog: campaign.coverageBacklog ?? null,
    campaignReport: campaign.campaignReport ?? null,
    startedAt: campaign.startedAt,
    completedAt: campaign.completedAt ?? null,
    updatedAt: campaign.updatedAt,
    ...(targetCount !== undefined && { targetCount }),
    ...(chainCount !== undefined && { chainCount }),
    ...(findingCount !== undefined && { findingCount }),
    ...(artifactCount !== undefined && { artifactCount }),
    ...(coverage !== undefined && { coverage }),
  };
}

function serializeVulnerabilityWithPah(v) {
  return {
    id: v.id.toString(),
    scanId: v.scanId.toString(),
    rank: v.rank ?? null,
    pahState: v.pahState ?? 'candidate',
    pahStateArtifact: v.pahStateArtifact ?? null,
    pahStateHistory: v.pahStateHistory ?? [],
    pahChainId: v.pahChainId?.toString() ?? null,
    pahRuntimeResult: v.pahRuntimeResult ?? null,
    pahProductionPath: v.pahProductionPath ?? null,
    pahReportability: v.pahReportability ?? null,
    pahPayability: v.pahPayability ?? null,
    pahProgramSlug: v.pahProgramSlug ?? null,
    jsonAnswer: v.jsonAnswer && typeof v.jsonAnswer === 'object' ? v.jsonAnswer : {},
    postScriptAnswer: v.postScriptAnswer && typeof v.postScriptAnswer === 'object' ? v.postScriptAnswer : null,
    insertedAt: v.insertedAt,
    updatedAt: v.updatedAt,
  };
}

function serializePahChain(chain, options = {}) {
  const { vulnerabilityCount, vulnerabilities } = options;
  return {
    id: chain.id.toString(),
    campaignId: chain.campaignId.toString(),
    name: chain.name,
    description: chain.description ?? null,
    severity: chain.severity ?? null,
    preconditions: chain.preconditions ?? [],
    exploitFlow: chain.exploitFlow ?? null,
    runtimeResult: chain.runtimeResult ?? null,
    state: chain.state,
    insertedAt: chain.insertedAt,
    updatedAt: chain.updatedAt,
    ...(vulnerabilityCount !== undefined && { vulnerabilityCount }),
    ...(vulnerabilities !== undefined && { vulnerabilities }),
  };
}

function serializePahTarget(target) {
  return {
    id: target.id.toString(),
    campaignId: target.campaignId.toString(),
    component: target.component,
    filesObservations: target.filesObservations ?? null,
    estLoc: target.estLoc?.toString() ?? null,
    depth: target.depth,
    deepPct: target.deepPct?.toString() ?? null,
    invariants: target.invariants ?? null,
    findings: target.findings ?? null,
    notes: target.notes ?? null,
    insertedAt: target.insertedAt,
    updatedAt: target.updatedAt,
  };
}

function coverageDepthCounts(targets) {
  const counts = { deep: 0, shallow: 0, medium: 0, untouched: 0, skipped: 0 };
  for (const target of targets) {
    if (counts[target.depth] !== undefined) counts[target.depth] += 1;
  }
  return { ...counts, total: targets.length };
}

function isLiveWebTarget(targetKind) {
  return ['web_app', 'domain', 'domain_list'].includes(String(targetKind || ''));
}

async function buildWebCoverage(scanId) {
  const [endpoints, tasks, profiles] = await Promise.all([
    prisma.httpEndpoint.findMany({
      where: { scanId },
      orderBy: [{ path: 'asc' }, { method: 'asc' }],
      select: {
        id: true,
        method: true,
        url: true,
        path: true,
        params: true,
        contentType: true,
        authRequired: true,
        source: true,
        target: { select: { value: true, state: true } },
      },
    }),
    prisma.webTask.findMany({
      where: { scanId, endpointId: { not: null } },
      select: {
        id: true,
        endpointId: true,
        vulnClass: true,
        authProfile: true,
        state: true,
        attempts: true,
        vulnerabilityId: true,
      },
    }),
    prisma.scanAuthProfile.findMany({ where: { scanId }, select: { label: true, role: true, status: true } }),
  ]);
  const byEndpoint = new Map();
  for (const task of tasks) {
    const key = task.endpointId?.toString();
    if (!key) continue;
    const list = byEndpoint.get(key) || [];
    list.push(task);
    byEndpoint.set(key, list);
  }
  const roleByLabel = new Map(profiles.map((profile) => [profile.label, profile.role || profile.label]));
  const targets = endpoints.map((endpoint) => {
    const endpointTasks = byEndpoint.get(endpoint.id.toString()) || [];
    const doneTasks = endpointTasks.filter((task) => ['done', 'no_signal'].includes(task.state));
    const allTasksComplete = endpointTasks.length > 0 && doneTasks.length === endpointTasks.length;
    const someTasksComplete = doneTasks.length > 0;
    const allTasksSkipped =
      endpointTasks.length > 0 && endpointTasks.every((task) => ['skipped', 'blocked_by_scope'].includes(task.state));
    const depth =
      allTasksSkipped || endpoint.target?.state !== 'attackable'
        ? 'skipped'
        : allTasksComplete
          ? 'deep'
          : someTasksComplete
            ? 'medium'
            : endpointTasks.length
              ? 'shallow'
              : 'untouched';
    const roleLabel = (label) => (label === 'none' ? 'unauthenticated' : roleByLabel.get(label) || label);
    const rolesPlanned = [...new Set(endpointTasks.map((task) => roleLabel(task.authProfile || 'none')))];
    const rolesTested = [...new Set(doneTasks.map((task) => roleLabel(task.authProfile || 'none')))];
    const taskStates = endpointTasks.reduce((counts, task) => {
      counts[task.state] = (counts[task.state] || 0) + 1;
      return counts;
    }, {});
    const method = String(endpoint.method || 'GET').toUpperCase();
    const surfaceKind = /graphql|\/api(?:\/|$)|\/v\d+\//i.test(endpoint.path || '') ? 'api_operation' : 'web_route';
    return {
      id: `web-${endpoint.id}`,
      component: `${method} ${endpoint.path || endpoint.url}`,
      surfaceKind,
      coverageKey: endpoint.url,
      depth,
      estLoc: null,
      methodsTested: [...new Set(doneTasks.map(() => method))],
      methodsPlanned: [...new Set(endpointTasks.map(() => method))],
      rolesTested,
      rolesPlanned,
      taskCount: endpointTasks.length,
      completedTaskCount: doneTasks.length,
      skippedTaskCount: endpointTasks.filter((task) => ['skipped', 'blocked_by_scope'].includes(task.state)).length,
      findingCount: endpointTasks.filter((task) => task.vulnerabilityId).length,
      authRequired: endpoint.authRequired,
      scopeState: endpoint.target?.state || 'blocked',
      source: endpoint.source || 'recon',
      taskStates,
      params: endpoint.params ?? [],
      contentType: endpoint.contentType ?? null,
      invariants: null,
      findings: endpointTasks.some((task) => task.vulnerabilityId)
        ? `${endpointTasks.filter((task) => task.vulnerabilityId).length} finding-linked task(s)`
        : null,
      notes: `scope=${endpoint.target?.state || 'blocked'} · source=${endpoint.source || 'recon'} · ${doneTasks.length}/${endpointTasks.length} tasks complete`,
      insertedAt: null,
      updatedAt: null,
    };
  });
  const roleCoverage = [...new Set(targets.flatMap((target) => target.rolesTested))];
  const surfaceKindCounts = targets.reduce((counts, target) => {
    counts[target.surfaceKind] = (counts[target.surfaceKind] || 0) + 1;
    return counts;
  }, {});
  const taskSummary = tasks.reduce((counts, task) => {
    counts[task.state] = (counts[task.state] || 0) + 1;
    return counts;
  }, {});
  return {
    targets,
    coverage: {
      ...coverageDepthCounts(targets),
      web: true,
      roles: roleCoverage,
      configuredRoles: profiles.map((profile) => ({
        role: profile.role || profile.label,
        label: profile.label,
        status: profile.status,
      })),
      surfaceKinds: surfaceKindCounts,
      tasks: taskSummary,
    },
  };
}

function serializePahProgram(program) {
  return {
    id: program.id.toString(),
    slug: program.slug,
    platform: program.platform,
    name: program.name,
    url: program.url ?? null,
    inScope: program.inScope ?? [],
    outOfScope: program.outOfScope ?? [],
    exclusions: program.exclusions ?? [],
    severityGrid: program.severityGrid ?? null,
    minPayoutSeverity: program.minPayoutSeverity ?? null,
    minConfidence: program.minConfidence?.toString() ?? '0',
    requirePoc: program.requirePoc,
    requireKyc: program.requireKyc,
    notes: program.notes ?? null,
    loadedAt: program.loadedAt,
    insertedAt: program.insertedAt,
    updatedAt: program.updatedAt,
  };
}

function serializePahArtifact(artifact) {
  return {
    id: artifact.id.toString(),
    scanId: artifact.scanId.toString(),
    vulnerabilityId: artifact.vulnerabilityId?.toString() ?? null,
    campaignId: artifact.campaignId?.toString() ?? null,
    metadataId: artifact.metadataId?.toString() ?? null,
    artifactVersion: artifact.artifactVersion,
    kind: artifact.kind,
    status: artifact.status,
    producer: artifact.producer,
    repoCommit: artifact.repoCommit,
    containerImageDigest: artifact.containerImageDigest,
    command: artifact.command,
    exitCode: artifact.exitCode,
    stdoutSha256: artifact.stdoutSha256,
    stderrSha256: artifact.stderrSha256,
    manifestSha256: artifact.manifestSha256,
    payload: artifact.payload,
    verifiedByArtifactId: artifact.verifiedByArtifactId?.toString() ?? null,
    rejectionReason: artifact.rejectionReason,
    insertedAt: artifact.insertedAt,
    verifiedAt: artifact.verifiedAt,
    updatedAt: artifact.updatedAt,
  };
}

function canonicalJson(value) {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  if (value && typeof value === 'object') {
    return `{${Object.keys(value)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`)
      .join(',')}}`;
  }
  return JSON.stringify(value);
}

function pahArtifactPayload(record) {
  return {
    ...(record.payload && typeof record.payload === 'object' ? record.payload : {}),
    id: record.id.toString(),
    artifactVersion: record.artifactVersion,
    kind: record.kind,
    status: record.status,
    scanId: record.scanId.toString(),
    vulnerabilityId: record.vulnerabilityId?.toString(),
    metadataId: record.metadataId?.toString(),
    repoCommit: record.repoCommit,
    command: record.command,
    exitCode: record.exitCode,
    stdoutSha256: record.stdoutSha256,
    stderrSha256: record.stderrSha256,
    manifestSha256: record.manifestSha256,
  };
}

function webValidationManifestError(record) {
  const payload = record?.payload;
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    return 'Web validation evidence has no signed payload.';
  }
  if (payload.manifestAlgorithm !== 'sha256-json-v1') {
    return 'Web validation evidence uses an unsupported manifest algorithm.';
  }
  const declared = String(payload.manifestSha256 || '');
  if (!/^[a-f0-9]{64}$/i.test(declared) || record.manifestSha256 !== declared) {
    return 'Web validation manifest digest does not match its artifact record.';
  }
  const unsigned = { ...payload };
  delete unsigned.manifestSha256;
  const actual = createHash('sha256').update(canonicalJson(unsigned)).digest('hex');
  return actual === declared ? null : 'Web validation manifest digest does not match the captured evidence.';
}

function webValidationScopeError(scan, artifactPayload) {
  const policy = scan.scopePolicy || {};
  const requests = Array.isArray(artifactPayload.requests) ? artifactPayload.requests : [];
  if (!requests.length) return 'Web validation has no captured HTTP requests.';
  for (const request of requests) {
    let url;
    try {
      url = new URL(request.url);
    } catch {
      return 'Web validation contains an invalid request URL.';
    }
    if (url.username || url.password || !['http:', 'https:'].includes(url.protocol)) {
      return 'Web validation contains an unsafe request URL.';
    }
    if (scopeHostState(policy, url.hostname) !== 'attackable' || isProtectedUrl(policy, url.toString())) {
      return `Web validation request is not attackable under the frozen scan scope: ${url.hostname}.`;
    }
  }
  return null;
}

// ── Endpoints ────────────────────────────────────────────────────────────────

// GET /api/pah/campaigns — List all PAH campaigns.
router.get('/campaigns', async (req, res, next) => {
  try {
    const { scanId } = req.query;
    const where = {};
    if (scanId) {
      where.scanId = BigInt(scanId);
    }

    const campaigns = await prisma.pahCampaign.findMany({
      where,
      orderBy: [{ updatedAt: 'desc' }, { id: 'desc' }],
      include: {
        scan: { select: { targetKind: true } },
        _count: {
          select: {
            targets: true,
            chains: true,
          },
        },
      },
    });

    const scanIds = [...new Set(campaigns.map((campaign) => campaign.scanId))];
    const [findingGroups, artifactGroups] = scanIds.length
      ? await Promise.all([
          prisma.vulnerability.groupBy({
            by: ['scanId'],
            where: { scanId: { in: scanIds } },
            _count: { _all: true },
          }),
          prisma.pahArtifact.groupBy({
            by: ['scanId'],
            where: { scanId: { in: scanIds } },
            _count: { _all: true },
          }),
        ])
      : [[], []];
    const findingCounts = new Map(findingGroups.map((row) => [row.scanId.toString(), row._count._all]));
    const artifactCounts = new Map(artifactGroups.map((row) => [row.scanId.toString(), row._count._all]));

    const result = await Promise.all(
      campaigns.map(async (campaign) => {
        const isWeb = isLiveWebTarget(campaign.scan?.targetKind);
        const web = isWeb ? await buildWebCoverage(campaign.scanId) : null;
        const targets = web
          ? web.targets
          : await prisma.pahTarget.findMany({ where: { campaignId: campaign.id }, select: { depth: true } });

        const webCoverage = web?.coverage || null;
        const depthCounts = webCoverage || coverageDepthCounts(targets);

        return serializePahCampaign(campaign, {
          targetCount: isWeb ? targets.length : campaign._count.targets,
          chainCount: campaign._count.chains,
          findingCount: findingCounts.get(campaign.scanId.toString()) || 0,
          artifactCount: artifactCounts.get(campaign.scanId.toString()) || 0,
          coverage: depthCounts,
        });
      })
    );

    res.json(result);
  } catch (e) {
    next(e);
  }
});

// GET /api/pah/campaigns/:id — Get a single campaign with full details.
router.get('/campaigns/:id', async (req, res, next) => {
  try {
    const id = BigInt(req.params.id);
    const campaign = await prisma.pahCampaign.findUnique({
      where: { id },
      include: {
        scan: { select: { targetKind: true } },
        _count: {
          select: {
            targets: true,
            chains: true,
          },
        },
      },
    });

    if (!campaign) return res.status(404).json({ error: 'Campaign not found.' });

    const [storedTargets, chains] = await Promise.all([
      prisma.pahTarget.findMany({
        where: { campaignId: campaign.id },
        orderBy: [{ component: 'asc' }],
      }),
      prisma.pahChain.findMany({
        where: { campaignId: campaign.id },
        orderBy: [{ updatedAt: 'desc' }],
        include: {
          _count: {
            select: { vulnerabilities: true },
          },
        },
      }),
    ]);
    const webCoverage = isLiveWebTarget(campaign.scan?.targetKind) ? await buildWebCoverage(campaign.scanId) : null;
    const targets = webCoverage ? webCoverage.targets : storedTargets;

    // Compute state breakdown across vulnerabilities linked to this campaign's chains.
    const chainIds = chains.map((c) => c.id);
    const chainVulns =
      chainIds.length > 0
        ? await prisma.vulnerability.findMany({
            where: { pahChainId: { in: chainIds } },
            select: { pahState: true },
          })
        : [];

    // Also include unlinked vulnerabilities from the campaign's scan.
    const scanVulns = await prisma.vulnerability.findMany({
      where: {
        scanId: campaign.scanId,
        ...(chainIds.length > 0 ? { pahChainId: null } : {}),
      },
      select: { pahState: true },
    });

    const stateBreakdown = {};
    for (const v of [...chainVulns, ...scanVulns]) {
      const state = v.pahState || 'candidate';
      stateBreakdown[state] = (stateBreakdown[state] || 0) + 1;
    }

    // Coverage summary.
    const depthCounts = webCoverage?.coverage || coverageDepthCounts(targets);

    const result = {
      ...serializePahCampaign(campaign, {
        targetCount: webCoverage ? targets.length : campaign._count.targets,
        chainCount: campaign._count.chains,
      }),
      targets: webCoverage ? targets : targets.map(serializePahTarget),
      chains: chains.map((chain) => serializePahChain(chain, { vulnerabilityCount: chain._count.vulnerabilities })),
      coverage: depthCounts,
      stateBreakdown,
    };

    res.json(result);
  } catch (e) {
    next(e);
  }
});

// POST /api/pah/campaigns — Create a PAH campaign for a scan.
router.post('/campaigns', async (req, res, next) => {
  try {
    const body = req.body || {};
    const { scanId, mode } = body;
    const errors = [];

    if (!scanId) {
      errors.push({ field: 'scanId', message: 'scanId is required.' });
    }
    if (!mode || !['discovery', 'submission'].includes(mode)) {
      errors.push({ field: 'mode', message: 'mode must be "discovery" or "submission".' });
    }

    if (errors.length) {
      return res.status(400).json({ errors });
    }

    // Validate the scan exists.
    const scan = await prisma.scan.findUnique({ where: { id: BigInt(scanId) } });
    if (!scan) {
      return res.status(404).json({ error: 'Scan not found.' });
    }

    const created = await prisma.pahCampaign.create({
      data: {
        scanId: BigInt(scanId),
        mode,
        status: 'active',
        config: {},
      },
    });

    const campaign = await prisma.pahCampaign.findUnique({
      where: { id: created.id },
      include: {
        _count: {
          select: {
            targets: true,
            chains: true,
          },
        },
      },
    });

    res.status(201).json(
      serializePahCampaign(campaign, {
        targetCount: campaign._count.targets,
        chainCount: campaign._count.chains,
      })
    );
  } catch (e) {
    next(e);
  }
});

// POST /api/pah/campaigns/:id/program-snapshots
router.post('/campaigns/:id/program-snapshots', async (req, res, next) => {
  try {
    const campaignId = BigInt(req.params.id);
    const { programSlug, sourceUrl, sourceText, rules } = req.body || {};
    const errors = [];
    if (!programSlug || typeof programSlug !== 'string') {
      errors.push({ field: 'programSlug', message: 'programSlug is required.' });
    }
    if (!sourceUrl || typeof sourceUrl !== 'string' || !/^https?:\/\//i.test(sourceUrl)) {
      errors.push({ field: 'sourceUrl', message: 'sourceUrl must be an HTTP(S) URL.' });
    }
    if (!sourceText || typeof sourceText !== 'string') {
      errors.push({ field: 'sourceText', message: 'The exact captured program source text is required.' });
    }
    if (!rules || typeof rules !== 'object' || Array.isArray(rules)) {
      errors.push({ field: 'rules', message: 'Structured program rules are required.' });
    }
    if (errors.length) return res.status(400).json({ errors });

    const campaign = await prisma.pahCampaign.findUnique({ where: { id: campaignId } });
    if (!campaign) return res.status(404).json({ error: 'Campaign not found.' });
    const capturedAt = new Date();
    const sourceSha256 = createHash('sha256').update(sourceText, 'utf8').digest('hex');
    const rulesSha256 = createHash('sha256').update(canonicalJson(rules), 'utf8').digest('hex');
    const snapshot = await prisma.pahProgramSnapshot.create({
      data: {
        scanId: campaign.scanId,
        campaignId,
        programSlug: programSlug.trim(),
        sourceUrl,
        sourceSha256,
        capturedAt,
        rules: { ...rules, sourceSha256, rulesSha256 },
      },
    });
    res.status(201).json({
      id: snapshot.id.toString(),
      scanId: snapshot.scanId.toString(),
      campaignId: snapshot.campaignId?.toString() ?? null,
      programSlug: snapshot.programSlug,
      sourceUrl: snapshot.sourceUrl,
      sourceSha256: snapshot.sourceSha256,
      capturedAt: snapshot.capturedAt,
      rules: snapshot.rules,
    });
  } catch (e) {
    next(e);
  }
});

// POST /api/pah/campaigns/:id/targets
router.post('/campaigns/:id/targets', async (req, res, next) => {
  try {
    const campaignId = BigInt(req.params.id);
    const body = req.body || {};
    const allowedDepths = ['untouched', 'shallow', 'medium', 'deep', 'skipped'];
    if (!body.component || typeof body.component !== 'string' || !allowedDepths.includes(body.depth)) {
      return res.status(400).json({ error: 'component and a valid honest depth are required.' });
    }
    if (body.depth === 'deep' && (!body.invariants || !String(body.invariants).trim())) {
      return res.status(400).json({ error: 'Deep coverage requires stated invariants.' });
    }
    const campaign = await prisma.pahCampaign.findUnique({ where: { id: campaignId } });
    if (!campaign) return res.status(404).json({ error: 'Campaign not found.' });
    const target = await prisma.pahTarget.create({
      data: {
        campaignId,
        component: body.component.trim(),
        filesObservations: body.filesObservations || null,
        estLoc: body.estLoc == null ? null : BigInt(body.estLoc),
        depth: body.depth,
        deepPct: body.deepPct == null ? null : body.deepPct,
        invariants: body.invariants || null,
        findings: body.findings || null,
        notes: body.notes || null,
      },
    });
    res.status(201).json(serializePahTarget(target));
  } catch (e) {
    next(e);
  }
});

// GET /api/pah/campaigns/:id/findings — List all findings in a campaign.
router.get('/campaigns/:id/findings', async (req, res, next) => {
  try {
    const campaignId = BigInt(req.params.id);
    const campaign = await prisma.pahCampaign.findUnique({ where: { id: campaignId } });
    if (!campaign) return res.status(404).json({ error: 'Campaign not found.' });

    // Get all chains for this campaign, then their vulnerabilities
    const chains = await prisma.pahChain.findMany({
      where: { campaignId },
      select: { id: true },
    });
    const chainIds = chains.map((c) => c.id);

    let vulnerabilities = [];
    if (chainIds.length > 0) {
      vulnerabilities = await prisma.vulnerability.findMany({
        where: { pahChainId: { in: chainIds } },
        orderBy: [{ rank: 'asc' }, { id: 'asc' }],
      });
    }

    // Also include unlinked vulnerabilities from the scan
    const scanVulns = await prisma.vulnerability.findMany({
      where: {
        scanId: campaign.scanId,
        pahChainId: null,
      },
      orderBy: [{ id: 'desc' }],
      take: 50,
    });

    const all = [...vulnerabilities, ...scanVulns];
    // Deduplicate by id
    const seen = new Set();
    const deduped = [];
    for (const v of all) {
      if (!seen.has(v.id.toString())) {
        seen.add(v.id.toString());
        deduped.push(v);
      }
    }

    res.json(deduped.map(serializeVulnerabilityWithPah));
  } catch (e) {
    next(e);
  }
});

// GET /api/pah/chains — List all exploit chains.
router.get('/chains', async (req, res, next) => {
  try {
    const { campaignId } = req.query;
    const where = {};
    if (campaignId) {
      where.campaignId = BigInt(campaignId);
    }

    const chains = await prisma.pahChain.findMany({
      where,
      orderBy: [{ updatedAt: 'desc' }, { id: 'desc' }],
      include: {
        _count: {
          select: { vulnerabilities: true },
        },
      },
    });

    const result = chains.map((chain) =>
      serializePahChain(chain, { vulnerabilityCount: chain._count.vulnerabilities })
    );

    res.json(result);
  } catch (e) {
    next(e);
  }
});

// GET /api/pah/chains/:id — Get a single chain with vulnerabilities.
router.get('/chains/:id', async (req, res, next) => {
  try {
    const id = BigInt(req.params.id);
    const chain = await prisma.pahChain.findUnique({
      where: { id },
      include: {
        _count: {
          select: { vulnerabilities: true },
        },
      },
    });

    if (!chain) return res.status(404).json({ error: 'Chain not found.' });

    const vulnerabilities = await prisma.vulnerability.findMany({
      where: { pahChainId: chain.id },
      orderBy: [{ rank: 'asc' }, { id: 'asc' }],
    });

    const result = serializePahChain(chain, {
      vulnerabilityCount: chain._count.vulnerabilities,
      vulnerabilities: vulnerabilities.map(serializeVulnerabilityWithPah),
    });

    res.json(result);
  } catch (e) {
    next(e);
  }
});

// POST /api/pah/chains/:id/confirm — Mark a chain as runtime_confirmed.
router.post('/chains/:id/confirm', async (req, res, next) => {
  try {
    const id = BigInt(req.params.id);
    const body = req.body || {};
    const { runtimeResult } = body;

    if (!runtimeResult) {
      return res.status(400).json({ error: 'runtimeResult is required.' });
    }

    const existing = await prisma.pahChain.findUnique({
      where: { id },
      include: { campaign: { select: { scanId: true } } },
    });
    if (!existing) return res.status(404).json({ error: 'Chain not found.' });
    const artifactCheck = validateChainArtifact(runtimeResult);
    if (!artifactCheck.valid) return res.status(400).json({ error: artifactCheck.error });
    const vulnerabilityIds = runtimeResult.vulnerabilityIds.map((value) => BigInt(value));
    const vulnerabilities = await prisma.vulnerability.findMany({
      where: { id: { in: vulnerabilityIds }, pahChainId: id },
      select: { id: true, pahState: true },
    });
    if (
      vulnerabilities.length !== vulnerabilityIds.length ||
      vulnerabilities.some((vulnerability) => vulnerability.pahState !== 'runtime_confirmed')
    ) {
      return res.status(400).json({
        error: 'Every chain member must belong to this chain and already be runtime_confirmed.',
      });
    }

    const verifiedArtifact = await prisma.pahArtifact.create({
      data: {
        scanId: existing.campaign.scanId,
        campaignId: existing.campaignId,
        artifactVersion: Number(runtimeResult.artifactVersion || 1),
        kind: 'chain_execution',
        status: 'verified',
        producer: 'independent_verifier',
        command: runtimeResult.command,
        exitCode: runtimeResult.exitCode,
        stdoutSha256: runtimeResult.stdoutSha256,
        stderrSha256: runtimeResult.stderrSha256,
        manifestSha256: runtimeResult.manifestSha256,
        payload: runtimeResult,
        verifiedAt: new Date(),
      },
    });
    await prisma.pahChain.update({
      where: { id },
      data: {
        state: 'runtime_confirmed',
        runtimeResult: { ...runtimeResult, artifactId: verifiedArtifact.id.toString() },
      },
    });

    const serialized = await prisma.pahChain.findUnique({
      where: { id },
      include: {
        _count: {
          select: { vulnerabilities: true },
        },
      },
    });

    res.json(serializePahChain(serialized, { vulnerabilityCount: serialized._count.vulnerabilities }));
  } catch (e) {
    next(e);
  }
});

// GET /api/pah/vulnerabilities/:id/artifacts
router.get('/vulnerabilities/:id/artifacts', async (req, res, next) => {
  try {
    const vulnerabilityId = BigInt(req.params.id);
    const vulnerability = await prisma.vulnerability.findUnique({
      where: { id: vulnerabilityId },
      select: { id: true },
    });
    if (!vulnerability) return res.status(404).json({ error: 'Vulnerability not found.' });
    const artifacts = await prisma.pahArtifact.findMany({
      where: { vulnerabilityId },
      orderBy: [{ insertedAt: 'desc' }, { id: 'desc' }],
    });
    res.json(artifacts.map(serializePahArtifact));
  } catch (e) {
    next(e);
  }
});

// POST /api/pah/vulnerabilities/:id/web-gates/:gate — record a Web2 PAH gate.
// These are explicitly operator-attested links to captured HTTP evidence; this
// endpoint never replays requests or describes them as Foundry fork results.
router.post('/vulnerabilities/:id/web-gates/:gate', async (req, res, next) => {
  try {
    const vulnerabilityId = BigInt(req.params.id);
    const gate = String(req.params.gate || '').toLowerCase();
    const body = req.body || {};
    const vulnerability = await prisma.vulnerability.findUnique({
      where: { id: vulnerabilityId },
      select: { id: true, scanId: true, pahState: true },
    });
    if (!vulnerability) return res.status(404).json({ error: 'Vulnerability not found.' });

    const scan = await prisma.scan.findUnique({
      where: { id: vulnerability.scanId },
      select: { id: true, targetKind: true, scopePolicy: true },
    });
    if (!isLiveWebTarget(scan?.targetKind)) {
      return res.status(409).json({ error: 'Web2 PAH gates are only available for live web scans.' });
    }

    const gateConfig = {
      production_exploitable: { kind: 'production_path', expectedState: 'runtime_confirmed' },
      reportable: { kind: 'reportability', expectedState: 'production_exploitable' },
      payable: { kind: 'payability', expectedState: 'reportable' },
    }[gate];
    if (!gateConfig)
      return res.status(400).json({ error: 'gate must be production_exploitable, reportable, or payable.' });
    if ((vulnerability.pahState || 'candidate') !== gateConfig.expectedState) {
      return res.status(409).json({
        error: `This gate requires PAH state ${gateConfig.expectedState}.`,
        currentState: vulnerability.pahState || 'candidate',
      });
    }
    if (typeof body.operatorAttestation !== 'string' || body.operatorAttestation.trim().length < 20) {
      return res
        .status(400)
        .json({ error: 'operatorAttestation must describe the human review (at least 20 characters).' });
    }

    let verifiedByArtifactId = null;
    let metadataId = null;
    let payload = {
      artifactVersion: 1,
      kind: gateConfig.kind,
      status: 'verified',
      proofType: 'web',
      verificationMethod: 'operator_attested_linkage_to_deterministic_http_capture',
      networkReplayPerformed: false,
      operatorAttestation: body.operatorAttestation.trim(),
    };

    if (gate === 'production_exploitable') {
      if (!/^\d+$/.test(String(body.webValidationArtifactId || ''))) {
        return res.status(400).json({ error: 'webValidationArtifactId is required.' });
      }
      const evidence = await prisma.pahArtifact.findUnique({ where: { id: BigInt(body.webValidationArtifactId) } });
      if (
        !evidence ||
        evidence.scanId !== scan.id ||
        evidence.vulnerabilityId !== vulnerability.id ||
        evidence.kind !== 'web_validation' ||
        evidence.status !== 'captured' ||
        evidence.producer !== 'web_validator'
      ) {
        return res
          .status(400)
          .json({ error: 'The linked artifact must be this finding’s captured deterministic web-validation result.' });
      }
      const webEvidence = pahArtifactPayload(evidence);
      const evidenceCheck = validateWebValidationArtifact(webEvidence);
      if (!evidenceCheck.valid) return res.status(400).json({ error: evidenceCheck.error });
      const scopeError = webValidationScopeError(scan, webEvidence);
      if (scopeError) return res.status(400).json({ error: scopeError });

      let rawTargetUrl;
      try {
        rawTargetUrl = new URL(String(body.targetUrl || webEvidence.url || ''));
      } catch {
        return res.status(400).json({ error: 'targetUrl must be a valid URL from the captured proof.' });
      }
      if (rawTargetUrl.username || rawTargetUrl.password || !['http:', 'https:'].includes(rawTargetUrl.protocol)) {
        return res.status(400).json({ error: 'targetUrl cannot contain credentials and must use HTTP or HTTPS.' });
      }
      const matchingRequest = webEvidence.requests.some((request) => {
        try {
          const requestUrl = new URL(request.url);
          return requestUrl.origin === rawTargetUrl.origin && requestUrl.pathname === rawTargetUrl.pathname;
        } catch {
          return false;
        }
      });
      if (
        !matchingRequest ||
        scopeHostState(scan.scopePolicy, rawTargetUrl.hostname) !== 'attackable' ||
        isProtectedUrl(scan.scopePolicy, rawTargetUrl.toString())
      ) {
        return res
          .status(400)
          .json({ error: 'targetUrl must match a captured request on an attackable, unprotected host.' });
      }
      if (body.targetEnvironment !== 'production') {
        return res
          .status(400)
          .json({ error: 'Set targetEnvironment to production only after confirming this is the production asset.' });
      }
      payload = {
        ...payload,
        webValidationArtifactId: evidence.id.toString(),
        targetUrl: `${rawTargetUrl.origin}${rawTargetUrl.pathname || '/'}`,
        targetHost: rawTargetUrl.hostname,
        targetEnvironment: 'production',
        attackerRole: body.attackerRole,
        impactSummary: body.impactSummary,
        preconditions: body.preconditions,
        webExploitPath: body.webExploitPath,
        verdict: 'PRODUCTION_EXPLOITABLE',
      };
      verifiedByArtifactId = evidence.id;
      metadataId = evidence.metadataId;
    } else if (gate === 'reportable') {
      const pathId = String(body.productionPathArtifactId || '');
      if (!/^\d+$/.test(pathId) || !/^\d+$/.test(String(body.programSnapshotId || ''))) {
        return res.status(400).json({ error: 'productionPathArtifactId and programSnapshotId are required.' });
      }
      const [pathArtifact, snapshot] = await Promise.all([
        prisma.pahArtifact.findUnique({ where: { id: BigInt(pathId) } }),
        prisma.pahProgramSnapshot.findUnique({ where: { id: BigInt(body.programSnapshotId) } }),
      ]);
      if (
        !pathArtifact ||
        pathArtifact.scanId !== scan.id ||
        pathArtifact.vulnerabilityId !== vulnerability.id ||
        pathArtifact.kind !== 'production_path' ||
        pathArtifact.status !== 'verified' ||
        pathArtifact.payload?.proofType !== 'web'
      ) {
        return res.status(400).json({
          error: 'productionPathArtifactId must reference this finding’s verified Web2 production-path artifact.',
        });
      }
      if (!snapshot || snapshot.scanId !== scan.id)
        return res.status(400).json({ error: 'programSnapshotId must belong to this scan.' });
      payload = {
        ...payload,
        productionPathArtifactId: pathArtifact.id.toString(),
        programSnapshotId: snapshot.id.toString(),
        reportabilityVerdict: 'REPORTABLE',
        checklist: body.checklist,
        adversarialReview: body.adversarialReview,
      };
      verifiedByArtifactId = pathArtifact.id;
    } else {
      const reportabilityId = String(body.reportabilityArtifactId || '');
      if (!/^\d+$/.test(reportabilityId) || !/^\d+$/.test(String(body.programSnapshotId || ''))) {
        return res.status(400).json({ error: 'reportabilityArtifactId and programSnapshotId are required.' });
      }
      const [reportability, snapshot] = await Promise.all([
        prisma.pahArtifact.findUnique({ where: { id: BigInt(reportabilityId) } }),
        prisma.pahProgramSnapshot.findUnique({ where: { id: BigInt(body.programSnapshotId) } }),
      ]);
      if (
        !reportability ||
        reportability.scanId !== scan.id ||
        reportability.vulnerabilityId !== vulnerability.id ||
        reportability.kind !== 'reportability' ||
        reportability.status !== 'verified' ||
        reportability.payload?.proofType !== 'web' ||
        String(reportability.payload?.programSnapshotId) !== String(body.programSnapshotId)
      ) {
        return res.status(400).json({
          error:
            'reportabilityArtifactId must reference this finding’s verified Web2 reportability artifact for the same program snapshot.',
        });
      }
      if (!snapshot || snapshot.scanId !== scan.id)
        return res.status(400).json({ error: 'programSnapshotId must belong to this scan.' });
      payload = {
        ...payload,
        reportabilityArtifactId: reportability.id.toString(),
        programSnapshotId: snapshot.id.toString(),
        payoutVerdict: body.payoutVerdict,
        severityGridUsed: body.severityGridUsed,
        meetsMinPayout: body.meetsMinPayout,
        meetsPocRequirement: body.meetsPocRequirement,
      };
      verifiedByArtifactId = reportability.id;
    }

    const artifactCheck = validatePahArtifact(gate, payload);
    if (!artifactCheck.valid) return res.status(400).json({ error: artifactCheck.error });
    const manifestSha256 = createHash('sha256').update(canonicalJson(payload)).digest('hex');
    const campaign = await prisma.pahCampaign.findFirst({ where: { scanId: scan.id }, select: { id: true } });
    const artifact = await prisma.pahArtifact.create({
      data: {
        scanId: scan.id,
        vulnerabilityId: vulnerability.id,
        campaignId: campaign?.id ?? null,
        metadataId,
        artifactVersion: 1,
        kind: gateConfig.kind,
        status: 'verified',
        producer: 'human_reviewer',
        repoCommit: 'LIVE_TARGET',
        manifestSha256,
        payload,
        verifiedByArtifactId,
        verifiedAt: new Date(),
      },
    });
    res.status(201).json(serializePahArtifact(artifact));
  } catch (e) {
    next(e);
  }
});

// POST /api/pah/vulnerabilities/:id/promote
router.post('/vulnerabilities/:id/promote', async (req, res, next) => {
  try {
    const id = BigInt(req.params.id);
    const body = req.body || {};
    const { targetState, artifactId } = body;
    const errors = [];

    if (!targetState) {
      errors.push({ field: 'targetState', message: 'targetState is required.' });
    }
    if (!artifactId || !/^\d+$/.test(String(artifactId))) {
      errors.push({ field: 'artifactId', message: 'artifactId is required and must be a positive integer.' });
    }

    if (errors.length) {
      return res.status(400).json({ errors });
    }

    const normalizedTarget = targetState.toLowerCase();
    const result = await prisma.$transaction(async (tx) => {
      const vulnerability = await tx.vulnerability.findUnique({ where: { id } });
      if (!vulnerability) return { status: 404, error: 'Vulnerability not found.' };
      const scan = await tx.scan.findUnique({
        where: { id: vulnerability.scanId },
        select: { id: true, targetKind: true, scopePolicy: true },
      });

      const currentState = vulnerability.pahState || 'candidate';
      const transition = validatePahTransition(currentState, normalizedTarget, {
        allowDirectRuntimeProof: normalizedTarget === 'runtime_confirmed' && isLiveWebTarget(scan?.targetKind),
      });
      if (!transition.valid) {
        return { status: 400, error: transition.error, currentState };
      }

      const artifactRecord = await tx.pahArtifact.findUnique({ where: { id: BigInt(artifactId) } });
      if (!artifactRecord) return { status: 404, error: 'PAH artifact not found.', currentState };
      if (artifactRecord.scanId !== vulnerability.scanId || artifactRecord.vulnerabilityId !== vulnerability.id) {
        return { status: 400, error: 'Artifact does not belong to this vulnerability and scan.', currentState };
      }
      const isCapturedWebValidation =
        artifactRecord.kind === 'web_validation' &&
        artifactRecord.status === 'captured' &&
        ((artifactRecord.producer === 'web_validator' && artifactRecord.payload?.independentReplay !== true) ||
          (artifactRecord.producer === 'independent_verifier' && artifactRecord.payload?.independentReplay === true));
      if (
        normalizedTarget === 'runtime_confirmed' &&
        isLiveWebTarget(scan?.targetKind) &&
        (artifactRecord.kind !== 'web_validation' ||
          artifactRecord.producer !== 'independent_verifier' ||
          artifactRecord.payload?.independentReplay !== true ||
          artifactRecord.payload?.requestReplayPerformed !== true)
      ) {
        return {
          status: 400,
          error:
            'Web runtime confirmation requires a captured replay executed by the trusted independent-verifier worker.',
          currentState,
        };
      }
      if (normalizedTarget === 'runtime_confirmed' && isLiveWebTarget(scan?.targetKind)) {
        const manifestError = webValidationManifestError(artifactRecord);
        if (manifestError) return { status: 400, error: manifestError, currentState };
      }
      if (artifactRecord.status !== 'verified' && !isCapturedWebValidation) {
        return {
          status: 400,
          error: 'Promotion requires a verified artifact or a captured confirmed web-validation result.',
          currentState,
        };
      }

      const artifact = pahArtifactPayload(artifactRecord);
      const artifactCheck = validatePahArtifact(normalizedTarget, artifact);
      if (!artifactCheck.valid) {
        return { status: 400, error: artifactCheck.error, currentState };
      }
      if (normalizedTarget === 'production_exploitable') {
        if (artifact.proofType === 'web') {
          if (!isLiveWebTarget(scan?.targetKind))
            return { status: 400, error: 'Web proof cannot promote a repository scan.', currentState };
          const webArtifact = await tx.pahArtifact.findUnique({
            where: { id: BigInt(artifact.webValidationArtifactId) },
          });
          if (
            !webArtifact ||
            webArtifact.scanId !== scan.id ||
            webArtifact.vulnerabilityId !== vulnerability.id ||
            webArtifact.kind !== 'web_validation' ||
            webArtifact.status !== 'captured' ||
            webArtifact.producer !== 'independent_verifier' ||
            webArtifact.payload?.independentReplay !== true
          ) {
            return {
              status: 400,
              error: 'Web production evidence must link this finding’s captured deterministic HTTP validation.',
              currentState,
            };
          }
          const manifestError = webValidationManifestError(webArtifact);
          if (manifestError) return { status: 400, error: manifestError, currentState };
          const webEvidence = pahArtifactPayload(webArtifact);
          const webCheck = validateWebValidationArtifact(webEvidence);
          const scopeError = webValidationScopeError(scan, webEvidence);
          if (!webCheck.valid || scopeError) {
            return { status: 400, error: scopeError || webCheck.error, currentState };
          }
          let targetUrl;
          try {
            targetUrl = new URL(artifact.targetUrl);
          } catch {
            return { status: 400, error: 'Web production target URL is invalid.', currentState };
          }
          const capturedTarget = webEvidence.requests.some((request) => {
            try {
              const requestUrl = new URL(request.url);
              return requestUrl.origin === targetUrl.origin && requestUrl.pathname === targetUrl.pathname;
            } catch {
              return false;
            }
          });
          if (
            targetUrl.username ||
            targetUrl.password ||
            !['http:', 'https:'].includes(targetUrl.protocol) ||
            !capturedTarget ||
            scopeHostState(scan.scopePolicy, targetUrl.hostname) !== 'attackable' ||
            isProtectedUrl(scan.scopePolicy, targetUrl.toString())
          ) {
            return {
              status: 400,
              error: 'Web production target is outside attackable scope or protected.',
              currentState,
            };
          }
        } else {
          const runtimeArtifact = await tx.pahArtifact.findUnique({
            where: { id: BigInt(artifact.runtimeArtifactId) },
          });
          if (
            !runtimeArtifact ||
            runtimeArtifact.vulnerabilityId !== vulnerability.id ||
            runtimeArtifact.kind !== 'runtime_execution' ||
            runtimeArtifact.status !== 'verified'
          ) {
            return { status: 400, error: 'Production evidence must link the verified runtime artifact.', currentState };
          }
        }
      }
      if (normalizedTarget === 'reportable' || normalizedTarget === 'payable') {
        const snapshot = await tx.pahProgramSnapshot.findUnique({
          where: { id: BigInt(artifact.programSnapshotId) },
        });
        if (!snapshot || snapshot.scanId !== vulnerability.scanId) {
          return { status: 400, error: 'Program snapshot does not belong to this scan.', currentState };
        }
        if (artifact.proofType === 'web') {
          const linkedId =
            normalizedTarget === 'reportable' ? artifact.productionPathArtifactId : artifact.reportabilityArtifactId;
          const expectedKind = normalizedTarget === 'reportable' ? 'production_path' : 'reportability';
          const linked = /^\d+$/.test(String(linkedId || ''))
            ? await tx.pahArtifact.findUnique({ where: { id: BigInt(linkedId) } })
            : null;
          if (
            !linked ||
            linked.scanId !== vulnerability.scanId ||
            linked.vulnerabilityId !== vulnerability.id ||
            linked.kind !== expectedKind ||
            linked.status !== 'verified' ||
            linked.payload?.proofType !== 'web'
          ) {
            return {
              status: 400,
              error: `Web ${normalizedTarget} evidence must link this finding’s verified ${expectedKind} artifact.`,
              currentState,
            };
          }
          if (
            normalizedTarget === 'payable' &&
            String(linked.payload?.programSnapshotId) !== String(artifact.programSnapshotId)
          ) {
            return {
              status: 400,
              error: 'Web payability and reportability must use the same program snapshot.',
              currentState,
            };
          }
        }
      }
      if (normalizedTarget === 'submission_ready') {
        const priorIds = artifact.priorArtifactIds.map((value) => BigInt(value));
        const priorArtifacts = await tx.pahArtifact.findMany({
          where: {
            id: { in: priorIds },
            vulnerabilityId: vulnerability.id,
            status: artifact.proofType === 'web' ? { in: ['captured', 'verified'] } : 'verified',
          },
          select: { kind: true, status: true, payload: true },
        });
        const webProof = artifact.proofType === 'web';
        const eligible = priorArtifacts.filter(
          (item) => !webProof || item.payload?.proofType === 'web' || item.kind === 'web_validation'
        );
        const kinds = new Set(eligible.map((item) => item.kind));
        const requiredKinds = webProof
          ? ['web_validation', 'production_path', 'reportability', 'payability']
          : ['static_signal', 'runtime_execution', 'production_path', 'reportability', 'payability'];
        if (requiredKinds.some((kind) => !kinds.has(kind))) {
          return {
            status: 400,
            error: 'Submission bundle must reference verified artifacts for every prior gate.',
            currentState,
          };
        }
      }

      const history = Array.isArray(vulnerability.pahStateHistory) ? vulnerability.pahStateHistory : [];
      const historyEntry = {
        from: currentState,
        to: normalizedTarget,
        artifactId: artifactRecord.id.toString(),
        timestamp: new Date().toISOString(),
      };
      const updateData = {
        pahState: normalizedTarget,
        pahStateArtifact: { artifactId: artifactRecord.id.toString() },
        pahStateArtifactId: artifactRecord.id,
        pahStateHistory: [...history, historyEntry],
      };
      if (normalizedTarget === 'runtime_confirmed') updateData.pahRuntimeResult = artifact;
      if (normalizedTarget === 'production_exploitable') updateData.pahProductionPath = artifact;
      if (normalizedTarget === 'reportable') updateData.pahReportability = artifact;
      if (normalizedTarget === 'payable') updateData.pahPayability = artifact;

      const updated = await tx.vulnerability.update({ where: { id }, data: updateData });
      if (!['rejected', 'research_lead', 'by_design', 'parked_advisory'].includes(normalizedTarget)) {
        await tx.scan.updateMany({
          where: { id: vulnerability.scanId, status: { in: ['completed', 'post_processing'] } },
          data: { status: 'post_processing' },
        });
      }
      return { status: 200, updated, historyEntry };
    });

    if (result.error) {
      return res.status(result.status).json({
        error: result.error,
        currentState: result.currentState,
        targetState: normalizedTarget,
      });
    }
    const { updated, historyEntry } = result;
    res.json({
      id: updated.id.toString(),
      pahState: updated.pahState,
      pahStateArtifact: updated.pahStateArtifact,
      pahStateHistory: updated.pahStateHistory,
      pahRuntimeResult: updated.pahRuntimeResult ?? null,
      pahProductionPath: updated.pahProductionPath ?? null,
      pahReportability: updated.pahReportability ?? null,
      pahPayability: updated.pahPayability ?? null,
      pahProgramSlug: updated.pahProgramSlug ?? null,
      transition: historyEntry,
    });
  } catch (e) {
    next(e);
  }
});

// GET /api/pah/programs — List all registered bounty programs.
router.get('/programs', async (req, res, next) => {
  try {
    const programs = await prisma.pahProgram.findMany({
      orderBy: [{ name: 'asc' }],
    });
    res.json(programs.map(serializePahProgram));
  } catch (e) {
    next(e);
  }
});

// POST /api/pah/programs — Create a new program configuration.
router.post('/programs', async (req, res, next) => {
  const body = req.body || {};
  try {
    const errors = [];

    if (!body.slug || typeof body.slug !== 'string' || !body.slug.trim()) {
      errors.push({ field: 'slug', message: 'slug is required and must be a non-empty string.' });
    }
    if (!body.platform || typeof body.platform !== 'string' || !body.platform.trim()) {
      errors.push({ field: 'platform', message: 'platform is required and must be a non-empty string.' });
    }
    if (!body.name || typeof body.name !== 'string' || !body.name.trim()) {
      errors.push({ field: 'name', message: 'name is required and must be a non-empty string.' });
    }

    if (errors.length) {
      return res.status(400).json({ errors });
    }

    // Check for slug uniqueness.
    const existing = await prisma.pahProgram.findUnique({ where: { slug: body.slug } });
    if (existing) {
      return res.status(409).json({ error: `A program with slug "${body.slug}" already exists.` });
    }

    const program = await prisma.pahProgram.create({
      data: {
        slug: body.slug,
        platform: body.platform,
        name: body.name,
        url: body.url || null,
        inScope: Array.isArray(body.inScope) ? body.inScope : [],
        outOfScope: Array.isArray(body.outOfScope) ? body.outOfScope : [],
        exclusions: Array.isArray(body.exclusions) ? body.exclusions : [],
        severityGrid: body.severityGrid || null,
        minPayoutSeverity: body.minPayoutSeverity || null,
        minConfidence: body.minConfidence != null ? body.minConfidence : 0,
        requirePoc: body.requirePoc !== undefined ? Boolean(body.requirePoc) : true,
        requireKyc: body.requireKyc !== undefined ? Boolean(body.requireKyc) : false,
        notes: body.notes || null,
        knownIssuesUrl: body.knownIssuesUrl || null,
      },
    });

    res.status(201).json(serializePahProgram(program));
  } catch (e) {
    // Handle Prisma unique constraint violation.
    if (e.code === 'P2002' && e.meta?.target?.includes('slug')) {
      return res.status(409).json({ error: `A program with slug "${body.slug}" already exists.` });
    }
    next(e);
  }
});

// GET /api/pah/benchmarks/cases
router.get('/workflow-packs', async (req, res, next) => {
  try {
    const packs = await prisma.pahWorkflowPack.findMany({
      where: { enabled: true },
      orderBy: [{ protocolFamily: 'asc' }, { impactClass: 'asc' }, { slug: 'asc' }],
    });
    res.json(packs.map((pack) => ({ ...pack, id: pack.id.toString() })));
  } catch (e) {
    next(e);
  }
});

// GET /api/pah/benchmarks/cases
router.get('/benchmarks/cases', async (req, res, next) => {
  try {
    const visibility = req.query.visibility;
    const where = visibility ? { visibility: String(visibility) } : {};
    const cases = await prisma.pahBenchmarkCase.findMany({
      where,
      orderBy: [{ slug: 'asc' }],
      select: {
        id: true,
        slug: true,
        visibility: true,
        repoFull: true,
        vulnerableCommit: true,
        fixedCommit: true,
        workflowName: true,
        expectedTerminalState: true,
        active: true,
        insertedAt: true,
        updatedAt: true,
        _count: { select: { runs: true } },
      },
    });
    res.json(
      cases.map((item) => ({
        ...item,
        id: item.id.toString(),
        runCount: item._count.runs,
        _count: undefined,
      }))
    );
  } catch (e) {
    next(e);
  }
});

// POST /api/pah/benchmarks/cases — Uses enhanced version from pahPrivateBenchmark at bottom of file
// (The enhanced version supports ground-truth grading with precision/recall/F1)

// POST /api/pah/benchmarks/runs
router.post('/benchmarks/runs', async (req, res, next) => {
  try {
    const body = req.body || {};
    if (!body.benchmarkCaseId || !/^\d+$/.test(String(body.benchmarkCaseId))) {
      return res.status(400).json({ error: 'benchmarkCaseId is required.' });
    }
    const benchmarkCase = await prisma.pahBenchmarkCase.findUnique({
      where: { id: BigInt(body.benchmarkCaseId) },
      select: { id: true, visibility: true },
    });
    if (!benchmarkCase) return res.status(404).json({ error: 'Benchmark case not found.' });
    if (benchmarkCase.visibility === 'holdout' && body.groundTruth) {
      return res.status(400).json({ error: 'Holdout ground truth cannot be supplied by a run request.' });
    }
    const run = await prisma.pahBenchmarkRun.create({
      data: {
        benchmarkCaseId: benchmarkCase.id,
        status: 'pending',
        model: body.model || null,
        harness: body.harness || null,
        workflowRevision: body.workflowRevision || null,
      },
    });
    res.status(201).json({ ...run, id: run.id.toString(), benchmarkCaseId: run.benchmarkCaseId.toString() });
  } catch (e) {
    next(e);
  }
});

// POST /api/pah/benchmarks/runs/:id/complete — Uses enhanced version from pahPrivateBenchmark at bottom of file
// (The enhanced version supports precision/recall/F1 grading, state progression scores, and benchmark trends)

// GET /api/pah/coverage/:campaignId — Get coverage summary for a campaign.
router.get('/coverage/:campaignId', async (req, res, next) => {
  try {
    const campaignId = BigInt(req.params.campaignId);

    const campaign = await prisma.pahCampaign.findUnique({
      where: { id: campaignId },
      select: { id: true, scanId: true, scan: { select: { targetKind: true } } },
    });
    if (!campaign) return res.status(404).json({ error: 'Campaign not found.' });

    if (isLiveWebTarget(campaign.scan?.targetKind)) {
      const web = await buildWebCoverage(campaign.scanId);
      const [chains, artifacts] = await Promise.all([
        prisma.pahChain.findMany({ where: { campaignId }, select: { id: true } }),
        prisma.pahArtifact.findMany({
          where: {
            scanId: campaign.scanId,
            kind: { in: ['web_validation', 'production_path', 'reportability', 'payability'] },
          },
          select: { kind: true, status: true },
        }),
      ]);
      const evidenceCounts = {};
      for (const artifact of artifacts) {
        const key = `${artifact.kind}:${artifact.status}`;
        evidenceCounts[key] = (evidenceCounts[key] || 0) + 1;
      }
      const vulnerabilityStateBreakdown = {};
      const vulns = await prisma.vulnerability.findMany({
        where: { scanId: campaign.scanId },
        select: { pahState: true },
      });
      for (const vulnerability of vulns) {
        const state = vulnerability.pahState || 'candidate';
        vulnerabilityStateBreakdown[state] = (vulnerabilityStateBreakdown[state] || 0) + 1;
      }
      return res.json({
        campaignId: campaignId.toString(),
        targetProfile: 'web2',
        proofModel: 'deterministic_http_evidence',
        totalTargets: web.targets.length,
        depthSummary: web.coverage,
        roleCoverage: web.coverage.roles,
        configuredRoles: web.coverage.configuredRoles,
        surfaceKindCounts: web.coverage.surfaceKinds,
        taskStateCounts: web.coverage.tasks,
        vulnerabilityStateBreakdown,
        evidenceCounts,
        targets: web.targets,
        chainsCount: chains.length,
      });
    }

    const targets = await prisma.pahTarget.findMany({
      where: { campaignId },
      orderBy: [{ component: 'asc' }],
    });

    // Depth summary.
    const depthCounts = { deep: 0, shallow: 0, medium: 0, untouched: 0, skipped: 0 };
    for (const t of targets) {
      if (depthCounts[t.depth] !== undefined) {
        depthCounts[t.depth]++;
      }
    }

    // Count vulnerabilities linked through chains.
    const chains = await prisma.pahChain.findMany({
      where: { campaignId },
      select: { id: true },
    });
    const chainIds = chains.map((c) => c.id);

    const artifacts = await prisma.pahArtifact.findMany({
      where: { campaignId, status: 'verified' },
      select: { kind: true },
    });
    const verifiedArtifactCounts = {};
    for (const artifact of artifacts) {
      verifiedArtifactCounts[artifact.kind] = (verifiedArtifactCounts[artifact.kind] || 0) + 1;
    }

    const vulnerabilityStateBreakdown = {};
    if (chainIds.length > 0) {
      const vulns = await prisma.vulnerability.findMany({
        where: { pahChainId: { in: chainIds } },
        select: { pahState: true },
      });
      for (const v of vulns) {
        const state = v.pahState || 'candidate';
        vulnerabilityStateBreakdown[state] = (vulnerabilityStateBreakdown[state] || 0) + 1;
      }
    }

    res.json({
      campaignId: campaignId.toString(),
      totalTargets: targets.length,
      depthSummary: depthCounts,
      vulnerabilityStateBreakdown,
      verifiedArtifactCounts,
      targets: targets.map(serializePahTarget),
      chainsCount: chains.length,
    });
  } catch (e) {
    next(e);
  }
});

// POST /api/pah/auto-promote/:scanId — Trigger auto-promotion for all completed steps.
router.post('/auto-promote/:scanId', async (req, res, next) => {
  try {
    const scanId = BigInt(req.params.scanId);
    const scan = await prisma.scan.findUnique({ where: { id: scanId }, select: { id: true } });
    if (!scan) return res.status(404).json({ error: 'Scan not found.' });

    // Run async but return immediately
    const result = await autoPromoteAllPending(scanId);
    res.json(result);
  } catch (e) {
    next(e);
  }
});

// GET /api/pah/auto-promote/status/:scanId — Summarize all captured PAH evidence.
router.get('/auto-promote/status/:scanId', async (req, res, next) => {
  try {
    const scanId = BigInt(req.params.scanId);
    const where = { scanId };
    const [totalArtifacts, byKind, byProducer, recentArtifacts] = await Promise.all([
      prisma.pahArtifact.count({ where }),
      prisma.pahArtifact.groupBy({ by: ['kind'], where, _count: { _all: true } }),
      prisma.pahArtifact.groupBy({ by: ['producer'], where, _count: { _all: true } }),
      prisma.pahArtifact.findMany({
        where,
        select: {
          id: true,
          kind: true,
          status: true,
          producer: true,
          vulnerabilityId: true,
          insertedAt: true,
        },
        orderBy: [{ insertedAt: 'desc' }, { id: 'desc' }],
        take: 50,
      }),
    ]);

    const artifactKinds = Object.fromEntries(byKind.map((row) => [row.kind, row._count._all]));
    const artifactProducers = Object.fromEntries(byProducer.map((row) => [row.producer, row._count._all]));

    res.json({
      totalArtifacts,
      artifactKinds,
      artifactProducers,
      recentArtifacts: recentArtifacts.slice(0, 20).map((a) => ({
        id: a.id.toString(),
        kind: a.kind,
        status: a.status,
        producer: a.producer,
        vulnerabilityId: a.vulnerabilityId?.toString() ?? null,
        insertedAt: a.insertedAt,
      })),
    });
  } catch (e) {
    next(e);
  }
});

// ── Program Snapshot Integrity ───────────────────────────────────────────────

// POST /api/pah/integrity/:campaignId — Run full integrity verification.
router.post('/integrity/:campaignId', async (req, res, next) => {
  try {
    const campaignId = BigInt(req.params.campaignId);
    const result = await verifyCampaignIntegrity(campaignId);
    if (result.error) return res.status(404).json(result);
    res.json(result);
  } catch (e) {
    next(e);
  }
});

// GET /api/pah/integrity/:campaignId/report — Get integrity report.
router.get('/integrity/:campaignId/report', async (req, res, next) => {
  try {
    const campaignId = BigInt(req.params.campaignId);
    const result = await generateIntegrityReport(campaignId);
    if (result.error) return res.status(404).json(result);
    res.json(result);
  } catch (e) {
    next(e);
  }
});

// ── Independent PoC Verification ─────────────────────────────────────────────

// POST /api/pah/escalations — create a resumable Super Triager case.
router.post('/escalations', async (req, res, next) => {
  try {
    const rawId = String(req.body?.vulnerabilityId || '');
    if (!/^[1-9]\d{0,18}$/.test(rawId))
      return res.status(400).json({ error: 'vulnerabilityId must be a positive integer.' });
    const result = await createFindingEscalationCase(BigInt(rawId), {
      controlledObject: req.body?.controlledObject,
    });
    if (result.error) return res.status(400).json(result);
    res.status(201).json(result.case);
  } catch (e) {
    next(e);
  }
});

router.get('/escalations/identities/:vulnerabilityId', async (req, res, next) => {
  try {
    const rawId = String(req.params.vulnerabilityId || '');
    if (!/^[1-9]\d{0,18}$/.test(rawId)) return res.status(400).json({ error: 'Invalid finding id.' });
    const vulnerability = await prisma.vulnerability.findUnique({
      where: { id: BigInt(rawId) },
      select: { scanId: true },
    });
    if (!vulnerability) return res.status(404).json({ error: 'Finding not found.' });
    const scan = await prisma.scan.findUnique({ where: { id: vulnerability.scanId }, select: { targetKind: true } });
    const profiles = await prisma.scanAuthProfile.findMany({
      where: { scanId: vulnerability.scanId, status: 'ready' },
      select: { label: true, role: true, kind: true },
      orderBy: [{ id: 'asc' }],
    });
    res.json({ targetKind: scan?.targetKind || null, identities: profiles });
  } catch (e) {
    next(e);
  }
});

// Put this before /escalations/:id so the static path is not parsed as a case id.
router.get('/escalations/by-finding/:vulnerabilityId', async (req, res, next) => {
  try {
    const rawId = String(req.params.vulnerabilityId || '');
    if (!/^[1-9]\d{0,18}$/.test(rawId)) return res.status(400).json({ error: 'Invalid finding id.' });
    res.json(await listFindingEscalationCases(BigInt(rawId)));
  } catch (e) {
    next(e);
  }
});

router.get('/escalations/:caseId', async (req, res, next) => {
  try {
    if (!/^[1-9]\d{0,18}$/.test(String(req.params.caseId))) return res.status(400).json({ error: 'Invalid case id.' });
    const result = await getFindingEscalationCase(BigInt(req.params.caseId));
    if (!result) return res.status(404).json({ error: 'Escalation case not found.' });
    res.json(result);
  } catch (e) {
    next(e);
  }
});

router.post('/escalations/:caseId/:action', async (req, res, next) => {
  try {
    if (!/^[1-9]\d{0,18}$/.test(String(req.params.caseId))) return res.status(400).json({ error: 'Invalid case id.' });
    const result = await controlFindingEscalationCase(BigInt(req.params.caseId), req.params.action, req.body || {});
    if (result.error) return res.status(409).json(result);
    res.json(result.case);
  } catch (e) {
    next(e);
  }
});

// POST /api/pah/verify/:vulnerabilityId/request — Request independent verification.
router.post('/verify/:vulnerabilityId/request', async (req, res, next) => {
  try {
    const vulnerabilityId = BigInt(req.params.vulnerabilityId);
    const body = req.body || {};
    if (!body.artifactId) return res.status(400).json({ error: 'artifactId is required.' });
    const artifactId = BigInt(body.artifactId);
    const artifact = await prisma.pahArtifact.findUnique({ where: { id: artifactId } });
    if (!artifact || artifact.vulnerabilityId !== vulnerabilityId) {
      return res.status(400).json({ error: 'Artifact does not belong to this finding.' });
    }
    const result = await createFindingEscalationCase(vulnerabilityId);
    if (result.error) return res.status(400).json(result);
    res.status(201).json(result.case);
  } catch (e) {
    next(e);
  }
});

// POST /api/pah/verify/:verificationArtifactId/submit — Submit verification result.
router.post('/verify/:verificationArtifactId/submit', (req, res) => {
  res.status(410).json({
    error:
      'Caller-submitted verification results are disabled. Create a Super Triager case; only the trusted engine verifier may record an executed replay.',
  });
});

// GET /api/pah/verify/pending/:scanId — Get all pending verification requests.
router.get('/verify/pending/:scanId', async (req, res, next) => {
  try {
    const scanId = BigInt(req.params.scanId);
    const pending = await getPendingVerifications(scanId);
    res.json(pending);
  } catch (e) {
    next(e);
  }
});

// GET /api/pah/verify/history/:vulnerabilityId — Get verification history.
router.get('/verify/history/:vulnerabilityId', async (req, res, next) => {
  try {
    const vulnerabilityId = BigInt(req.params.vulnerabilityId);
    const history = await getVerificationHistory(vulnerabilityId);
    res.json(history);
  } catch (e) {
    next(e);
  }
});

// ── Chain Composition (Phase 6) ──────────────────────────────────────────────

// POST /api/pah/compose/:campaignId — Run chain composition analysis.
router.post('/compose/:campaignId', async (req, res, next) => {
  try {
    const campaignId = BigInt(req.params.campaignId);
    const result = await composeChains(campaignId);
    res.json(result);
  } catch (e) {
    next(e);
  }
});

// POST /api/pah/chains/propose — Save a proposed chain from composition results.
router.post('/chains/propose', async (req, res, next) => {
  try {
    const body = req.body || {};
    if (!body.campaignId || !body.name) {
      return res.status(400).json({ error: 'campaignId and name are required.' });
    }

    const campaignId = BigInt(body.campaignId);
    const result = await saveProposedChain(campaignId, {
      name: body.name,
      description: body.description || null,
      severity: body.severity || 'high',
      preconditions: body.preconditions || [],
      exploitFlow: body.exploitFlow || null,
      findings: body.findings || [],
    });

    if (result.error) return res.status(400).json(result);
    res.status(201).json(result);
  } catch (e) {
    next(e);
  }
});

// ── Narrow Private Workflows ────────────────────────────────────────────────

// POST /api/pah/narrow-workflow/validate — Validate a narrow scope definition
router.post('/narrow-workflow/validate', (req, res, next) => {
  try {
    const validation = validateNarrowScope(req.body?.scope);
    res.json(validation);
  } catch (e) {
    next(e);
  }
});

// POST /api/pah/narrow-workflow/create — Create a narrow workflow config
router.post('/narrow-workflow/create', async (req, res, next) => {
  try {
    const result = await createNarrowWorkflow(req.body || {});
    if (result.error) return res.status(400).json(result);
    res.json(result);
  } catch (e) {
    next(e);
  }
});

// POST /api/pah/narrow-workflow/:scanId/cleanup — Clean up private workspace
router.post('/narrow-workflow/:scanId/cleanup', async (req, res, next) => {
  try {
    const scanId = BigInt(req.params.scanId);
    const result = await cleanupPrivateWorkspace(scanId);
    res.json(result);
  } catch (e) {
    next(e);
  }
});

// ── Private Benchmark ────────────────────────────────────────────────────────

// POST /api/pah/benchmarks/cases — Create benchmark case (enhanced with ground-truth grading)
router.post('/benchmarks/cases', async (req, res, next) => {
  try {
    const body = req.body || {};
    const result = await createBenchmarkCase(body);
    if (result.error) return res.status(400).json(result);
    res.status(201).json(result);
  } catch (e) {
    if (e.code === 'P2002') return res.status(409).json({ error: 'Benchmark slug already exists.' });
    next(e);
  }
});

// POST /api/pah/benchmarks/runs/:id/complete — Complete with grading
const originalCompleteRun = async (req, res, next) => {
  try {
    const runId = BigInt(req.params.id);
    const body = req.body || {};
    if (!body.scanId) return res.status(400).json({ error: 'scanId is required.' });
    const result = await completeBenchmarkRun(runId, BigInt(body.scanId));
    if (result.error) return res.status(400).json(result);
    res.json(result);
  } catch (e) {
    next(e);
  }
};
// Register the enhanced version
router.post('/benchmarks/runs/:id/complete', originalCompleteRun);

// GET /api/pah/benchmarks/leaderboard — Get benchmark leaderboard
router.get('/benchmarks/leaderboard', async (req, res, next) => {
  try {
    const leaderboard = await getBenchmarkLeaderboard(req.query);
    res.json(leaderboard);
  } catch (e) {
    next(e);
  }
});

// GET /api/pah/benchmarks/trends/:slug — Get benchmark improvement trends
router.get('/benchmarks/trends/:slug', async (req, res, next) => {
  try {
    const trends = await getBenchmarkTrends(req.params.slug);
    res.json(trends);
  } catch (e) {
    next(e);
  }
});

// ── Self-Improvement Loop ────────────────────────────────────────────────────

// POST /api/pah/improve/:scanId/analyze — Analyze scan for improvements
router.post('/improve/:scanId/analyze', async (req, res, next) => {
  try {
    const scanId = BigInt(req.params.scanId);
    const result = await analyzeScanForImprovements(scanId);
    if (result.error) return res.status(404).json(result);
    res.json(result);
  } catch (e) {
    next(e);
  }
});

// GET /api/pah/improve/maturity — Assess PAH maturity level
router.get('/improve/maturity', async (req, res, next) => {
  try {
    const vulnerabilities = await prisma.vulnerability.findMany({ select: { pahState: true } });
    const confirmedRate =
      vulnerabilities.length > 0
        ? vulnerabilities.filter((v) => !['candidate', 'rejected'].includes(v.pahState || '')).length /
          vulnerabilities.length
        : 0;
    const maturity = assessMaturity({ score: confirmedRate });
    res.json(maturity);
  } catch (e) {
    next(e);
  }
});

// GET /api/pah/improve/:scanId/history — Get improvement history for a scan
router.get('/improve/:scanId/history', async (req, res, next) => {
  try {
    const scanId = BigInt(req.params.scanId);
    const history = await getImprovementHistory(scanId);
    res.json(history);
  } catch (e) {
    next(e);
  }
});

// ── Trusted Runtime Artifacts ────────────────────────────────────────────────

// POST /api/pah/artifacts/trusted — Create a trusted artifact
router.post('/artifacts/trusted', async (req, res, next) => {
  try {
    const body = req.body || {};
    const result = await createTrustedArtifact({
      scanId: body.scanId ? BigInt(body.scanId) : null,
      vulnerabilityId: body.vulnerabilityId ? BigInt(body.vulnerabilityId) : null,
      campaignId: body.campaignId ? BigInt(body.campaignId) : null,
      kind: body.kind,
      producer: body.producer,
      command: body.command || [],
      exitCode: body.exitCode,
      stdout: body.stdout,
      stderr: body.stderr,
      manifest: body.manifest,
      assertion: body.assertion,
      parentArtifactId: body.parentArtifactId ? BigInt(body.parentArtifactId) : null,
      metadataId: body.metadataId ? BigInt(body.metadataId) : null,
      repoCommit: body.repoCommit,
    });
    if (result.error) return res.status(400).json(result);
    res.status(201).json(result);
  } catch (e) {
    next(e);
  }
});

// POST /api/pah/artifacts/:id/verify — Verify artifact integrity
router.post('/artifacts/:id/verify', async (req, res, next) => {
  try {
    const id = BigInt(req.params.id);
    const result = await verifyArtifactIntegrity(id);
    res.json(result);
  } catch (e) {
    next(e);
  }
});

// GET /api/pah/artifacts/:id/custody — Get chain of custody
router.get('/artifacts/:id/custody', async (req, res, next) => {
  try {
    const id = BigInt(req.params.id);
    const chain = await getChainOfCustody(id);
    res.json(chain);
  } catch (e) {
    next(e);
  }
});

// GET /api/pah/artifacts/vulnerability/:vulnerabilityId/verify — Verify all artifacts for a vulnerability
router.get('/artifacts/vulnerability/:vulnerabilityId/verify', async (req, res, next) => {
  try {
    const vulnerabilityId = BigInt(req.params.vulnerabilityId);
    const results = await verifyVulnerabilityArtifacts(vulnerabilityId);
    res.json(results);
  } catch (e) {
    next(e);
  }
});

// ── Production-Fork Enforcement ──────────────────────────────────────────────

// POST /api/pah/production-fork/validate/:vulnerabilityId — Validate production exploit
router.post('/production-fork/validate/:vulnerabilityId', async (req, res, next) => {
  try {
    const id = BigInt(req.params.vulnerabilityId);
    const result = await validateProductionExploit(id);
    if (result.error) return res.status(400).json(result);
    res.json(result);
  } catch (e) {
    next(e);
  }
});

// POST /api/pah/production-fork/check-protections — Check for protection bypasses
router.post('/production-fork/check-protections', async (req, res, next) => {
  try {
    const result = checkProtectionBypasses(req.body?.jsonAnswer || {});
    res.json(result);
  } catch (e) {
    next(e);
  }
});

// POST /api/pah/production-fork/execution-plan/:vulnerabilityId — Generate execution plan
router.post('/production-fork/execution-plan/:vulnerabilityId', async (req, res, next) => {
  try {
    const vulnerability = await prisma.vulnerability.findUnique({
      where: { id: BigInt(req.params.vulnerabilityId) },
      select: { pahRuntimeResult: true, pahProductionPath: true },
    });
    if (!vulnerability) return res.status(404).json({ error: 'Vulnerability not found.' });
    if (!vulnerability.pahRuntimeResult) return res.status(400).json({ error: 'No runtime result found.' });
    const plan = generateExecutionPlan(vulnerability.pahRuntimeResult, req.body || {});
    res.json(plan);
  } catch (e) {
    next(e);
  }
});

// ── Cross-Scan Learning ──────────────────────────────────────────────────────

// GET /api/pah/learning/summary — Get learning summary
router.get('/learning/summary', async (req, res, next) => {
  try {
    const summary = await getLearningSummary();
    res.json(summary);
  } catch (e) {
    next(e);
  }
});

// POST /api/pah/learning/retrieve — Retrieve similar findings
router.post('/learning/retrieve', async (req, res, next) => {
  try {
    const body = req.body || {};
    const results = await retrieveSimilarFindings(body.query || '', body.options || {});
    res.json(results);
  } catch (e) {
    next(e);
  }
});

// GET /api/pah/learning/recommendations — Get scan recommendations
router.get('/learning/recommendations', async (req, res, next) => {
  try {
    const recommendations = await getScanRecommendations(req.query || {});
    res.json(recommendations);
  } catch (e) {
    next(e);
  }
});

// POST /api/pah/learning/index/:scanId — Index all findings from a scan into knowledge base
router.post('/learning/index/:scanId', async (req, res, next) => {
  try {
    const scanId = BigInt(req.params.scanId);
    const findings = await prisma.vulnerability.findMany({
      where: { scanId },
      select: { id: true, scanId: true, pahState: true, rank: true, jsonAnswer: true },
    });
    const results = [];
    for (const finding of findings) {
      const entry = await indexFinding(finding);
      results.push(entry);
    }
    res.json({ indexed: results.length, scanId: scanId.toString() });
  } catch (e) {
    next(e);
  }
});

export default router;
