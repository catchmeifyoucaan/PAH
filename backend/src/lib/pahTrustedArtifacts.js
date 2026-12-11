/**
 * Trusted Runtime Artifacts — Deterministic Replay + Producer Reputation
 *
 * Replaces the previous SHA256 chain-of-custody trust model with a two-pillar
 * system: (1) DETERMINISTIC REPLAY — re-executing the exact command and comparing
 * outputs (stdout, stderr, exitCode) byte-for-byte; (2) PRODUCER REPUTATION —
 * trust weighted by producer type (tool/agent/human), verified status, and
 * historical replay success rate. Chain-of-custody is preserved as metadata
 * (parent-walking) but the primary trust mechanism is replay verification.
 * Inspired by EVMbench's isolated grader and Trail of Bits' MCP-governed toolchain.
 */

import { createHash, randomBytes } from 'node:crypto';
import { spawn } from 'node:child_process';
import { prisma } from '../db.js';

// ── Constants ────────────────────────────────────────────────────────────────

export const TRUSTED_STATUS = Object.freeze({
  PENDING: 'pending', VERIFIED: 'verified', FAILED: 'failed', DISPUTED: 'disputed', EXPIRED: 'expired',
});

export const PRODUCER_TYPES = Object.freeze({
  AUTO_PROMOTER: 'auto_promoter', INDEPENDENT_VERIFIER: 'independent_verifier',
  CHAIN_COMPOSER: 'chain_composer', HUMAN_REVIEWER: 'human_reviewer',
  SELF_IMPROVEMENT: 'self_improvement', BENCHMARK_RUNNER: 'benchmark_runner',
});

export const TRUSTED_ARTIFACT_KINDS = Object.freeze({
  HYPOTHESIS: 'hypothesis', STATIC_SIGNAL: 'static_signal',
  RUNTIME_EXECUTION: 'runtime_execution', PRODUCTION_PATH: 'production_path',
  REPORTABILITY: 'reportability', PAYABILITY: 'payability',
  SUBMISSION_BUNDLE: 'submission_bundle', CHAIN_EXECUTION: 'chain_execution',
  VERIFICATION: 'verification', IMPROVEMENT: 'improvement',
});

// ── 1. Producer Reputation Model ─────────────────────────────────────────────
// Base trust levels. Tools get highest trust (deterministic, auditable), agents
// get medium (model-state-dependent), humans get high (but slow). Reputation
// adjusts via replay success rate (EMA), age, and version tracking.

const PRODUCER_REPUTATION_DEFAULTS = Object.freeze({
  forge: { baseTrust: 0.95, type: 'tool', verified: true },
  slither: { baseTrust: 0.95, type: 'tool', verified: true },
  clippy: { baseTrust: 0.90, type: 'tool', verified: true },
  cast: { baseTrust: 0.90, type: 'tool', verified: true },
  chisel: { baseTrust: 0.85, type: 'tool', verified: true },
  anvil: { baseTrust: 0.90, type: 'tool', verified: true },
  aderyn: { baseTrust: 0.85, type: 'tool', verified: true },
  echidna: { baseTrust: 0.90, type: 'tool', verified: true },
  hevm: { baseTrust: 0.90, type: 'tool', verified: true },
  auto_promoter: { baseTrust: 0.70, type: 'agent', verified: false },
  independent_verifier: { baseTrust: 0.80, type: 'agent', verified: false },
  chain_composer: { baseTrust: 0.75, type: 'agent', verified: false },
  self_improvement: { baseTrust: 0.65, type: 'agent', verified: false },
  benchmark_runner: { baseTrust: 0.85, type: 'tool', verified: true },
  human_reviewer: { baseTrust: 0.90, type: 'human', verified: true },
  reputation_snapshot: { baseTrust: 1.0, type: 'system', verified: true },
});

const reputationCache = new Map();
for (const [producer, cfg] of Object.entries(PRODUCER_REPUTATION_DEFAULTS)) {
  reputationCache.set(producer, { ...cfg, replaySuccessRate: 1.0, replayAttempts: 0, lastVerified: null, createdAt: new Date().toISOString() });
}

// ── 2. MCP-Style Tool Governance ─────────────────────────────────────────────
// Artifact production constrained to known, auditable toolchains.

const GOVERNED_TOOLCHAIN = Object.freeze({
  allowedProducers: ['forge', 'slither', 'cast', 'chisel', 'anvil', 'clippy', 'aderyn', 'echidna', 'hevm'],
  allowedCommands: [
    { prefix: 'forge', args: ['test', 'build', 'script', 'snapshot'] },
    { prefix: 'cast', args: ['send', 'call', 'balance', 'storage', 'block', 'code', 'logs'] },
    { prefix: 'slither', args: ['.'] },
    { prefix: 'anvil', args: ['--fork-url'] },
    { prefix: 'clippy', args: [] },
    { prefix: 'aderyn', args: [] },
    { prefix: 'echidna', args: ['test', 'fuzz'] },
    { prefix: 'hevm', args: ['exec', 'symbolic', 'dapptest'] },
    { prefix: 'chisel', args: [] },
  ],
  sandboxRequired: true, maxExecutionTimeMs: 300000, networkAccess: 'fork_only',
});

const ALWAYS_ALLOWED_PRODUCERS = [
  'auto_promoter', 'independent_verifier', 'chain_composer',
  'human_reviewer', 'self_improvement', 'benchmark_runner',
];

// ── Internal Helpers ─────────────────────────────────────────────────────────

function canonicalJson(value) {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  if (value && typeof value === 'object' && !Buffer.isBuffer(value)) {
    return `{${Object.keys(value).sort().map(k => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
  }
  return JSON.stringify(value);
}

function sha256(data) {
  return createHash('sha256').update(typeof data === 'string' ? data : data, typeof data === 'string' ? 'utf8' : undefined).digest('hex');
}

function runCommand(command, options = {}) {
  return new Promise((resolve) => {
    if (!Array.isArray(command) || command.length === 0) {
      return resolve({ stdout: Buffer.alloc(0), stderr: Buffer.from('No command provided', 'utf8'), exitCode: null, error: new Error('No command to execute') });
    }
    const child = spawn(command[0], command.slice(1), {
      stdio: ['ignore', 'pipe', 'pipe'],
      env: { PATH: process.env.PATH || '' },
      shell: false, timeout: options.timeoutMs || GOVERNED_TOOLCHAIN.maxExecutionTimeMs, windowsHide: true,
    });
    const stdoutChunks = [], stderrChunks = [];
    child.stdout.on('data', (c) => stdoutChunks.push(c));
    child.stderr.on('data', (c) => stderrChunks.push(c));
    let timedOut = false;
    const timer = setTimeout(() => { timedOut = true; child.kill('SIGTERM'); }, options.timeoutMs || GOVERNED_TOOLCHAIN.maxExecutionTimeMs);
    child.on('close', (exitCode) => {
      clearTimeout(timer);
      resolve({ stdout: Buffer.concat(stdoutChunks), stderr: Buffer.concat(stderrChunks), exitCode, error: timedOut ? new Error('Command timed out') : null });
    });
    child.on('error', (err) => {
      clearTimeout(timer);
      resolve({ stdout: Buffer.concat(stdoutChunks), stderr: Buffer.concat(stderrChunks), exitCode: null, error: err });
    });
  });
}

// ── 3. MCP Governance ───────────────────────────────────────────────────────

export function validateAgainstGovernedToolchain(options) {
  const { producer, command } = options;
  if (!producer) return { allowed: false, reason: 'Producer is required.' };
  if (!Array.isArray(command) || command.length === 0) return { allowed: false, reason: 'Command must be a non-empty array.' };
  if (ALWAYS_ALLOWED_PRODUCERS.includes(producer)) return { allowed: true, reason: 'Arbitrary producer — ungoverned but allowed.' };
  if (!GOVERNED_TOOLCHAIN.allowedProducers.includes(producer)) return { allowed: false, reason: `Producer '${producer}' is not in the governed toolchain.` };
  const matching = GOVERNED_TOOLCHAIN.allowedCommands.filter(e => e.prefix === command[0]);
  if (matching.length === 0) return { allowed: false, reason: `Command prefix '${command[0]}' does not match any governed toolchain entry for '${producer}'.` };
  for (const entry of matching) {
    if (entry.args.length === 0) return { allowed: true, reason: `Command '${command[0]}' is allowed (no args restriction).` };
    const cmdArgs = command.slice(1);
    let match = true;
    for (let i = 0; i < entry.args.length; i++) { if (i >= cmdArgs.length || cmdArgs[i] !== entry.args[i]) { match = false; break; } }
    if (match) return { allowed: true, reason: `Command '${command[0]} ${entry.args.join(' ')}' matches governed toolchain.` };
  }
  return { allowed: false, reason: `Command arguments '${command.slice(1).join(' ')}' do not match any allowed pattern for '${command[0]}'.` };
}

// ── 4. Producer Reputation ───────────────────────────────────────────────────

const REPUTATION_SNAPSHOT_KIND = 'reputation_snapshot';

async function saveReputationState() {
  try {
    const snapshot = {};
    for (const [producer, data] of reputationCache.entries()) {
      snapshot[producer] = { baseTrust: data.baseTrust, type: data.type, verified: data.verified, replaySuccessRate: data.replaySuccessRate, replayAttempts: data.replayAttempts, lastVerified: data.lastVerified, createdAt: data.createdAt };
    }
    const existing = await prisma.pahArtifact.findFirst({ where: { kind: REPUTATION_SNAPSHOT_KIND }, orderBy: { insertedAt: 'desc' } });
    if (existing) {
      await prisma.pahArtifact.update({ where: { id: existing.id }, data: { payload: { type: 'reputation_snapshot', snapshot, version: 2, capturedAt: new Date().toISOString() } } });
    }
  } catch { /* best-effort */ }
}

async function loadReputationState() {
  try {
    const snap = await prisma.pahArtifact.findFirst({ where: { kind: REPUTATION_SNAPSHOT_KIND }, orderBy: { insertedAt: 'desc' } });
    if (!snap?.payload?.snapshot) return;
    for (const [producer, record] of Object.entries(snap.payload.snapshot)) {
      if (reputationCache.has(producer)) {
        const existing = reputationCache.get(producer);
        reputationCache.set(producer, { ...existing, replaySuccessRate: record.replaySuccessRate ?? existing.replaySuccessRate, replayAttempts: record.replayAttempts ?? existing.replayAttempts, lastVerified: record.lastVerified ?? existing.lastVerified });
      } else {
        reputationCache.set(producer, { baseTrust: record.baseTrust ?? 0.5, type: record.type ?? 'unknown', verified: record.verified ?? false, replaySuccessRate: record.replaySuccessRate ?? 1.0, replayAttempts: record.replayAttempts ?? 0, lastVerified: record.lastVerified ?? null, createdAt: record.createdAt ?? new Date().toISOString() });
      }
    }
  } catch { /* best-effort */ }
}

loadReputationState();

export function getProducerReputation(producer) {
  if (!producer) return { trust: 0, type: 'unknown', verified: false, replaySuccessRate: 0, replayAttempts: 0, lastVerified: null };
  let entry = reputationCache.get(producer);
  if (!entry) {
    entry = { baseTrust: 0.5, type: 'unknown', verified: false, replaySuccessRate: 1.0, replayAttempts: 0, lastVerified: null, createdAt: new Date().toISOString() };
    reputationCache.set(producer, entry);
  }
  return { trust: entry.baseTrust, type: entry.type, verified: entry.verified, replaySuccessRate: entry.replaySuccessRate, replayAttempts: entry.replayAttempts, lastVerified: entry.lastVerified };
}

export async function updateProducerReputation(producer, success) {
  if (!producer) return;
  let entry = reputationCache.get(producer);
  if (!entry) {
    entry = { baseTrust: 0.5, type: 'unknown', verified: false, replaySuccessRate: 1.0, replayAttempts: 0, lastVerified: null, createdAt: new Date().toISOString() };
    reputationCache.set(producer, entry);
  }
  const alpha = 0.1;
  entry.replaySuccessRate = entry.replaySuccessRate + alpha * (success ? 1 - entry.replaySuccessRate : 0 - entry.replaySuccessRate);
  entry.replayAttempts += 1;
  if (success) entry.lastVerified = new Date().toISOString();
  saveReputationState();
}

// ── 5. Deterministic Replay (Primary Trust Mechanism) ────────────────────────

export async function replayArtifact(artifactId) {
  const id = BigInt(artifactId);
  const artifact = await prisma.pahArtifact.findUnique({
    where: { id },
    select: { id: true, command: true, exitCode: true, stdoutSha256: true, stderrSha256: true, kind: true, producer: true, payload: true, status: true },
  });
  if (!artifact) return { match: false, original: null, replay: null, differences: ['Artifact not found.'], producerReputation: null, error: 'Artifact not found.' };
  if (!Array.isArray(artifact.command) || artifact.command.length === 0) {
    return { match: false, original: null, replay: null, differences: ['Artifact has no recorded command to replay.'], producerReputation: getProducerReputation(artifact.producer), error: 'No command to replay.' };
  }

  const governance = validateAgainstGovernedToolchain({ producer: artifact.producer, command: artifact.command });
  if (!governance.allowed) {
    return {
      match: false,
      original: { exitCode: artifact.exitCode, stdoutSha256: artifact.stdoutSha256 || '', stderrSha256: artifact.stderrSha256 || '' },
      replay: null,
      differences: [`Replay was blocked by tool governance: ${governance.reason}`],
      producerReputation: getProducerReputation(artifact.producer),
      governanceWarning: governance.reason,
      error: 'Replay command was not executed because it is outside the governed toolchain.',
    };
  }
  const result = await runCommand(artifact.command);

  const replayStdoutSha = sha256(result.stdout);
  const replayStderrSha = sha256(result.stderr);
  const replayExit = result.exitCode;
  const differences = [];
  let match = true;

  if (replayExit !== artifact.exitCode) { differences.push(`Exit code mismatch: original=${artifact.exitCode}, replay=${replayExit}`); match = false; }
  if (replayStdoutSha !== artifact.stdoutSha256) { differences.push('Stdout SHA256 mismatch — output has changed since recording.'); match = false; }
  if (replayStderrSha !== artifact.stderrSha256) { differences.push('Stderr SHA256 mismatch — error output has changed since recording.'); match = false; }
  if (result.error) { differences.push(`Execution error: ${result.error.message}`); match = false; }
  if (!governance.allowed) { differences.push(`Governance warning: ${governance.reason}`); }

  await updateProducerReputation(artifact.producer, match);
  const producerRep = getProducerReputation(artifact.producer);

  return {
    match,
    original: { exitCode: artifact.exitCode, stdoutSha256: artifact.stdoutSha256 || '', stderrSha256: artifact.stderrSha256 || '' },
    replay: { exitCode: replayExit, stdoutSha256: replayStdoutSha, stderrSha256: replayStderrSha },
    differences,
    producerReputation: producerRep,
    governanceWarning: !governance.allowed ? governance.reason : null,
    error: result.error ? result.error.message : null,
  };
}

// ── 6. Create Trusted Artifact ───────────────────────────────────────────────

export async function createTrustedArtifact(options) {
  const { scanId, vulnerabilityId, campaignId, kind, producer, command, exitCode, stdout, stderr, manifest, assertion, parentArtifactId, metadataId, repoCommit } = options;
  if (!scanId) return { error: 'scanId is required.' };
  if (!kind) return { error: 'kind is required.' };
  if (!producer) return { error: 'producer is required.' };

  const cmdArr = Array.isArray(command) ? command : [];
  const hasCommand = cmdArr.length > 0;
  const governance = hasCommand ? validateAgainstGovernedToolchain({ producer, command: cmdArr }) : { allowed: true, reason: 'No command to validate.' };

  const stdoutHash = stdout ? sha256(stdout) : '';
  const stderrHash = stderr ? sha256(stderr) : '';
  const manifestHash = manifest ? sha256(typeof manifest === 'string' ? manifest : canonicalJson(manifest)) : '';

  const chainData = [String(scanId), vulnerabilityId ? String(vulnerabilityId) : '', kind, producer, stdoutHash, stderrHash, manifestHash, parentArtifactId ? String(parentArtifactId) : '', metadataId ? String(metadataId) : '', repoCommit || '', new Date().toISOString()].join('|');
  const chainHash = sha256(chainData);

  let parentChainHash = null;
  if (parentArtifactId) {
    try {
      const parent = await prisma.pahArtifact.findUnique({ where: { id: BigInt(parentArtifactId) }, select: { payload: true } });
      parentChainHash = parent?.payload?.chainHash || null;
    } catch { /* ignore */ }
  }

  const payload = { chainHash, chainData, parentChainHash, stdoutSha256: stdoutHash, stderrSha256: stderrHash, manifestSha256: manifestHash, producer, producerType: producer, signature: `${chainHash}.${randomBytes(8).toString('hex')}`, timestamp: new Date().toISOString(), replayCommand: cmdArr, assertion: assertion || null, governanceChecked: governance.allowed, governanceReason: governance.reason, artifactVersion: 2 };

  const artifact = await prisma.pahArtifact.create({
    data: { scanId, vulnerabilityId: vulnerabilityId || null, campaignId: campaignId || null, metadataId: metadataId || null, artifactVersion: 2, kind, status: TRUSTED_STATUS.PENDING, producer, repoCommit: repoCommit || '', command: cmdArr, exitCode: exitCode ?? null, stdoutSha256: stdoutHash || null, stderrSha256: stderrHash || null, manifestSha256: manifestHash || null, payload, verifiedAt: null },
  });

  let replay = null;
  let finalStatus = TRUSTED_STATUS.PENDING;

  if (hasCommand) {
    replay = await replayArtifact(artifact.id);
    const replayVerified = replay.match;

    const rep = replay.producerReputation;
    const effectiveTrust = rep ? rep.trust * rep.replaySuccessRate : 0.5;

    if (replayVerified) {
      finalStatus = TRUSTED_STATUS.VERIFIED;
      await updateProducerReputation(producer, true);
    } else if (!governance.allowed) {
      finalStatus = TRUSTED_STATUS.FAILED;
      await updateProducerReputation(producer, false);
    } else if (replay.error || replay.differences.length > 0 || effectiveTrust < 0.4) {
      finalStatus = TRUSTED_STATUS.FAILED;
      await updateProducerReputation(producer, false);
    }
  }

  const replayVerified = replay?.match ?? null;
  const replayError = replay?.error ?? (hasCommand ? null : 'No replay command was recorded; this artifact has not been executed or verified.');
  const replayDifferences = replay?.differences ?? (hasCommand ? [] : ['Artifact has no recorded command to replay.']);

  const updated = await prisma.pahArtifact.update({
    where: { id: artifact.id },
    data: { status: finalStatus, verifiedAt: finalStatus === TRUSTED_STATUS.VERIFIED ? new Date() : null, payload: { ...payload, replayVerified, replayError, replayDifferences, finalStatus, verifiedAt: finalStatus === TRUSTED_STATUS.VERIFIED ? new Date().toISOString() : null } },
  });

  return {
    id: String(updated.id), chainHash: payload.chainHash, parentChainHash: payload.parentChainHash,
    status: finalStatus, replayVerified, kind, producer, governance,
    producerReputation: getProducerReputation(producer),
    stdoutSha256: stdoutHash, stderrSha256: stderrHash,
    verifiedAt: updated.verifiedAt, signature: payload.signature,
    replayError, replayDifferences: replayDifferences.length > 0 ? replayDifferences : undefined,
  };
}

// ── 7. Verify Artifact Integrity ─────────────────────────────────────────────

export async function verifyArtifactIntegrity(artifactId) {
  const id = BigInt(artifactId);
  const artifact = await prisma.pahArtifact.findUnique({
    where: { id },
    select: { id: true, kind: true, status: true, producer: true, command: true, exitCode: true, stdoutSha256: true, stderrSha256: true, manifestSha256: true, repoCommit: true, payload: true, verifiedAt: true, insertedAt: true, metadataId: true, scanId: true, vulnerabilityId: true },
  });
  if (!artifact) return { valid: false, error: 'Artifact not found.', issues: ['Artifact not found.'] };

  const issues = [];
  const p = artifact.payload || {};

  // Chain-of-custody hash check (metadata)
  if (p.chainHash) {
    const expected = [String(artifact.scanId), artifact.vulnerabilityId ? String(artifact.vulnerabilityId) : '', artifact.kind, artifact.producer, artifact.stdoutSha256 || '', artifact.stderrSha256 || '', artifact.manifestSha256 || '', p.parentChainHash || '', artifact.metadataId ? String(artifact.metadataId) : '', artifact.repoCommit || ''].join('|');
    if (sha256(expected) !== p.chainHash) issues.push('Chain hash MISMATCH — artifact metadata has been modified since creation.');
  }

  // Deterministic replay
  const replay = await replayArtifact(artifactId);
  let replayTrusted = false;
  if (replay.error) {
    issues.push(`Replay error: ${replay.error}`);
  } else if (!Array.isArray(artifact.command) || artifact.command.length === 0) {
    issues.push('No command to replay — trust based solely on producer reputation.');
    const rep = getProducerReputation(artifact.producer);
    replayTrusted = rep.verified || (rep.trust * rep.replaySuccessRate) >= 0.6;
  } else if (replay.match) {
    replayTrusted = true;
  } else {
    issues.push(...replay.differences);
  }

  // Producer reputation check
  const rep = getProducerReputation(artifact.producer);
  if (!rep.verified && rep.replaySuccessRate < 0.5) {
    issues.push(`Producer '${artifact.producer}' has low reputation (replay success: ${(rep.replaySuccessRate * 100).toFixed(0)}%).`);
  }

  // Status consistency
  if (artifact.status === TRUSTED_STATUS.VERIFIED && !replayTrusted && artifact.command?.length > 0) {
    issues.push('Artifact status is VERIFIED but replay verification failed.');
  }

  // Staleness check
  const ageDays = (Date.now() - new Date(artifact.insertedAt).getTime()) / (24 * 60 * 60 * 1000);
  if (artifact.status === TRUSTED_STATUS.PENDING && ageDays > 30) {
    issues.push(`Artifact pending for ${ageDays.toFixed(1)} days (over 30-day threshold).`);
  }

  // Governance check
  if (Array.isArray(artifact.command) && artifact.command.length > 0) {
    const gov = validateAgainstGovernedToolchain({ producer: artifact.producer, command: artifact.command });
    if (!gov.allowed) issues.push(`Governance: ${gov.reason}`);
  }

  return {
    valid: issues.length === 0,
    error: issues.length === 0 ? null : 'Integrity issues found.',
    issues,
    replayResult: replay.error ? null : { match: replay.match, differences: replay.differences },
    producerReputation: rep, status: artifact.status,
    chainHash: p.chainHash || null, parentChainHash: p.parentChainHash || null,
    kind: artifact.kind, producer: artifact.producer, ageDays: Math.round(ageDays * 10) / 10,
  };
}

// ── 8. Chain of Custody (parent-walking with replay status) ──────────────────

export async function getChainOfCustody(artifactId) {
  const chain = [];
  let currentId = BigInt(artifactId);
  const visited = new Set();

  while (currentId && !visited.has(String(currentId))) {
    visited.add(String(currentId));
    const artifact = await prisma.pahArtifact.findUnique({
      where: { id: currentId },
      include: { vulnerability: { select: { id: true, pahState: true } } },
    });
    if (!artifact) break;

    const p = artifact.payload || {};
    let replayStatus = p.replayVerified === true ? 'verified' : p.replayVerified === false ? 'failed' : null;
    if (replayStatus === null && Array.isArray(artifact.command) && artifact.command.length > 0) {
      try {
        const result = await replayArtifact(artifact.id);
        replayStatus = result.match ? 'verified' : 'failed';
      } catch { replayStatus = 'error'; }
    }

    chain.push({
      id: String(artifact.id), kind: artifact.kind, status: artifact.status, producer: artifact.producer,
      chainHash: p.chainHash || null, parentChainHash: p.parentChainHash || null,
      replayStatus, producerReputation: getProducerReputation(artifact.producer),
      version: artifact.artifactVersion, vulnerabilityState: artifact.vulnerability?.pahState || null,
      createdAt: artifact.insertedAt, verifiedAt: artifact.verifiedAt,
    });

    if (!p.parentChainHash) break;
    try {
      const parent = await prisma.pahArtifact.findFirst({ where: { payload: { path: ['chainHash'], equals: p.parentChainHash } }, select: { id: true } });
      if (!parent || visited.has(String(parent.id))) break;
      currentId = parent.id;
    } catch { break; }
  }
  return chain;
}

// ── 9. Verify All Artifacts for a Vulnerability ──────────────────────────────

export async function verifyVulnerabilityArtifacts(vulnerabilityId) {
  const id = BigInt(vulnerabilityId);
  const artifacts = await prisma.pahArtifact.findMany({
    where: { vulnerabilityId: id },
    orderBy: [{ insertedAt: 'asc' }],
    select: { id: true, kind: true, producer: true, status: true, command: true, stdoutSha256: true, stderrSha256: true, exitCode: true, payload: true },
  });

  const results = [];
  for (const artifact of artifacts) {
    let replayMatch = null;
    const issues = [];

    if (Array.isArray(artifact.command) && artifact.command.length > 0) {
      const replay = await replayArtifact(artifact.id);
      replayMatch = replay.match;
      if (!replay.match) issues.push(...replay.differences);
    } else {
      issues.push('No command recorded — trust based on producer reputation only.');
    }

    if (Array.isArray(artifact.command) && artifact.command.length > 0) {
      const gov = validateAgainstGovernedToolchain({ producer: artifact.producer, command: artifact.command });
      if (!gov.allowed) issues.push(`Governance: ${gov.reason}`);
    }

    const rep = getProducerReputation(artifact.producer);
    const hasReplay = Array.isArray(artifact.command) && artifact.command.length > 0;
    let integrity;
    if (hasReplay && replayMatch === true) integrity = 'intact';
    else if (hasReplay && replayMatch === false) integrity = 'compromised';
    else if (!hasReplay && (rep.verified || rep.trust >= 0.8)) integrity = 'trusted_producer';
    else integrity = 'unverified';

    results.push({
      artifactId: String(artifact.id), kind: artifact.kind, producer: artifact.producer,
      status: artifact.status, integrity, replayMatch,
      issues: issues.length > 0 ? issues : undefined,
      producerReputation: rep,
    });
  }
  return results;
}

// ── Internal exports (for testing) ───────────────────────────────────────────

export const __internals = { runCommand, saveReputationState, loadReputationState, reputationCache, PRODUCER_REPUTATION_DEFAULTS, GOVERNED_TOOLCHAIN };
