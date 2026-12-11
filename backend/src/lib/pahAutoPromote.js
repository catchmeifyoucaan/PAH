/**
 * Import model-reported findings as candidates only.
 *
 * Model output can help discover a finding, but it cannot establish that a
 * validator ran, that a command exited successfully, or that a proof is
 * decisive. Promotion is reserved for an artifact written by a trusted
 * executor after it actually performs the relevant check.
 */
import { prisma } from '../db.js';

function plainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function redactCandidateText(value, limit) {
  return String(value || '')
    .replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, '[REDACTED_JWT]')
    .replace(/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+/gi, '$1 [REDACTED]')
    .replace(/\b(password|passwd|token|secret|authorization|api[_-]?key|client[_-]?secret|session[_-]?id)\b\s*[:=]\s*[^\s,;&"']+/gi, '$1=[REDACTED]')
    .replace(/\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi, '[REDACTED_EMAIL]')
    .slice(0, limit);
}

function extractFindingsFromOutput(outputJson) {
  if (!plainObject(outputJson)) return [];
  const raw = outputJson.findings || outputJson.candidates || outputJson.staticSignals || [];
  const candidates = [];
  if (Array.isArray(raw)) {
    for (const item of raw) {
      if (!plainObject(item)) continue;
      const title = redactCandidateText(item.title || item.name || item.description || 'Unnamed finding', 500).trim();
      const description = redactCandidateText(item.description || item.details || item.reason || '', 12_000).trim();
      candidates.push({ title, description, severity: item.severity || item.impact || null });
    }
  }
  if (!candidates.length && (outputJson.title || outputJson.description || outputJson.severity)) {
    candidates.push({
      title: redactCandidateText(outputJson.title || 'Unnamed finding', 500).trim(),
      description: redactCandidateText(outputJson.description || outputJson.details || '', 12_000).trim(),
      severity: outputJson.severity || null,
    });
  }
  return candidates.filter((item) => item.title);
}

export async function autoPromoteFromStep(stepMetadata) {
  const findings = extractFindingsFromOutput(stepMetadata.outputJson);
  if (!findings.length) return { promoted: 0, candidatesCreated: 0, reason: 'no model-reported findings' };

  let candidatesCreated = 0;
  for (const finding of findings) {
    const existing = await prisma.vulnerability.findFirst({
      where: {
        scanId: stepMetadata.scanId,
        jsonAnswer: { path: ['title'], equals: finding.title },
      },
      select: { id: true },
    });
    if (existing) continue;
    if (!stepMetadata.workflowId || !stepMetadata.id) continue;

    await prisma.vulnerability.create({
      data: {
        scanId: stepMetadata.scanId,
        workflowId: stepMetadata.workflowId,
        scanMetadataId: stepMetadata.id,
        prevId: 0n,
        jsonAnswer: {
          ...finding,
          source: 'model_candidate',
          provenance: 'model_claim_only',
          evidenceStatus: 'not_independently_verified',
          metadataId: stepMetadata.id.toString(),
          discoveredAt: new Date().toISOString(),
        },
        pahState: 'candidate',
        pahStateHistory: [],
      },
    });
    candidatesCreated += 1;
  }
  return { promoted: 0, candidatesCreated, totalCandidates: findings.length, targetState: 'candidate' };
}

export async function autoPromoteAllPending(scanId) {
  const steps = await prisma.stepMetadata.findMany({
    where: { scanId, status: 'completed', kind: 'step' },
    orderBy: [{ id: 'asc' }],
  });
  let candidatesCreated = 0;
  for (const step of steps) {
    let outputJson = step.outputJson;
    if (!outputJson) {
      const result = await prisma.stepResult.findFirst({
        where: {
          scanId,
          stepId: step.stepId,
          prevId: step.prevId || 0n,
          prevTable: step.prevTable || null,
          repeatRun: step.repeatRun || 1,
        },
        orderBy: [{ id: 'desc' }],
      });
      outputJson = result?.jsonAnswer;
    }
    if (!outputJson) continue;
    const imported = await autoPromoteFromStep({ ...step, outputJson });
    candidatesCreated += imported.candidatesCreated || 0;
  }
  return { processed: steps.length, promoted: 0, candidatesCreated };
}
