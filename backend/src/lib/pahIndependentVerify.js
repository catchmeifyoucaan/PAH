/**
 * Independent PoC Verification — Fork-and-Verify Engine
 *
 * Inspired by Trail of Bits' rigorous artifact verification pipeline,
 * Sherlock's contest judging process where findings are independently
 * validated by lead senior watson, and Code4rena's mitigation review.
 *
 * Core principle: NO finding ever promotes to runtime_confirmed without
 * an independent verifier re-executing the PoC in a clean environment.
 *
 * Live Web2 verification is queued through the trusted finding-escalation
 * worker. This module retains read-only history endpoints for older records.
 */
import { prisma } from '../db.js';

// ── Verification Status Constants ────────────────────────────────────────────

export const VERIFICATION_STATUS = Object.freeze({
  PENDING: 'pending',
  IN_PROGRESS: 'in_progress',
  PASSED: 'verified',
  FAILED: 'failed',
  DISPUTED: 'disputed',
});

// ── Independent Verifier Session ─────────────────────────────────────────────

/**
 * Request independent verification of a PoC artifact.
 * Creates a verification session that a separate agent can pick up.
 */
export async function requestIndependentVerification(vulnerabilityId, artifactId) {
  void vulnerabilityId;
  void artifactId;
  return {
    error: 'Manual verification sessions are disabled. Queue an executed replay through the Super Triager escalation case.',
  };
}

// ── Execute Verification ─────────────────────────────────────────────────────

/**
 * Submit a verification result from the independent verifier.
 * The verifier MUST NOT be the same agent that produced the original artifact.
 *
 * @param {BigInt} verificationArtifactId - The verification session artifact
 * @param {Object} result - The verification result
 * @param {number} result.exitCode - PoC exit code
 * @param {string[]} result.command - The command that was executed
 * @param {string} result.stdoutSha256 - SHA256 of stdout
 * @param {string} result.stderrSha256 - SHA256 of stderr
 * @param {string} result.manifestSha256 - SHA256 of any artifacts
 * @param {boolean} result.assertionDecisive - Whether the assertion is decisive
 * @param {string} result.replayCommand - Command to replay the verification
 * @param {string} [result.rejectionReason] - If verification failed, why
 */
export async function submitVerificationResult(verificationArtifactId, result) {
  void verificationArtifactId;
  void result;
  return {
    error: 'Caller-submitted verification results are never accepted. Only the trusted engine executor may save captured replay results.',
  };
}

// ── Pending Verification Queue ───────────────────────────────────────────────

/**
 * Get all pending verification requests for a scan.
 */
export async function getPendingVerifications(scanId) {
  const pending = await prisma.pahArtifact.findMany({
    where: {
      scanId,
      kind: 'runtime_execution',
      status: 'pending',
      producer: 'independent_verifier',
    },
    include: {
      vulnerability: {
        select: {
          id: true,
          pahState: true,
          jsonAnswer: true,
        },
      },
    },
    orderBy: [{ insertedAt: 'asc' }],
  });

  return pending.map((a) => ({
    id: a.id.toString(),
    vulnerabilityId: a.vulnerability?.id?.toString() || null,
    vulnerabilityState: a.vulnerability?.pahState || null,
    findingTitle: a.vulnerability?.jsonAnswer?.title || null,
    originalArtifactId: a.payload?.originalArtifactId || null,
    originalProducer: a.payload?.originalProducer || null,
    originalCommand: a.payload?.originalCommand || null,
    requestedAt: a.insertedAt,
  }));
}

// ─── Verification History ────────────────────────────────────────────────────

/**
 * Get the verification history for a vulnerability.
 */
export async function getVerificationHistory(vulnerabilityId) {
  const artifacts = await prisma.pahArtifact.findMany({
    where: {
      vulnerabilityId,
      kind: 'runtime_execution',
    },
    orderBy: [{ insertedAt: 'desc' }],
  });

  return artifacts.map((a) => ({
    id: a.id.toString(),
    version: a.artifactVersion,
    producer: a.producer,
    status: a.status,
    exitCode: a.exitCode,
    command: a.command,
    rejectionReason: a.rejectionReason,
    verifiedAt: a.verifiedAt,
    createdAt: a.insertedAt,
    isIndependentVerification: a.producer === 'independent_verifier',
  }));
}
