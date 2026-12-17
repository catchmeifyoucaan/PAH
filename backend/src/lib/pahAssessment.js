import { createHash } from 'node:crypto';

const gateNames = ['production_path', 'reportability', 'payability', 'submission_readiness'];
const gateStatuses = new Set(['passed', 'failed', 'inconclusive', 'not_evaluated', 'not_applicable']);
const verificationOutcomes = new Set(['supported', 'contradicted', 'inconclusive', 'execution_failed']);

export function assessmentView(answer = {}) {
  const raw = answer && typeof answer === 'object' ? answer : {};
  return {
    version: raw.assessment_version === 2 ? 2 : 1,
    sourceRevision: typeof raw.source_revision === 'string' ? raw.source_revision : null,
    runtimeArtifactId: raw.trusted_runtime_artifact_id ?? null,
    verificationReason: typeof raw.verification_reason === 'string' ? raw.verification_reason : '',
    surfaceId: typeof raw.surface_id === 'string' ? raw.surface_id : null,
    hypothesisId: typeof raw.hypothesis_id === 'string' ? raw.hypothesis_id : null,
    discoveryPass: Number.isInteger(raw.pah_discovery_pass) ? raw.pah_discovery_pass : null,
    loopPassesCompleted: Number.isInteger(raw.pah_loop_passes_completed) ? raw.pah_loop_passes_completed : null,
    loopStopReason: typeof raw.pah_loop_stop_reason === 'string' ? raw.pah_loop_stop_reason : null,
    verificationOutcome: verificationOutcomes.has(raw.verification_outcome) ? raw.verification_outcome : 'unknown',
    evidenceRefs: Array.isArray(raw.evidence_refs) ? raw.evidence_refs.filter((v) => typeof v === 'string') : [],
    blockers: Array.isArray(raw.blockers) ? raw.blockers.filter((v) => typeof v === 'string') : [],
    gates: Object.fromEntries(
      gateNames.map((name) => {
        const gate = raw.gate_evaluations?.[name];
        return [
          name,
          {
            status: gateStatuses.has(gate?.status) ? gate.status : 'unknown',
            reason: typeof gate?.reason === 'string' ? gate.reason : '',
            evidenceRefs: Array.isArray(gate?.evidence_refs) ? gate.evidence_refs : [],
          },
        ];
      })
    ),
  };
}

export function snapshotAssessmentResources({ workflow, steps, skills, postScripts, rankers, settings }) {
  const { assessment_snapshot: _snapshot, ...configuration } = settings.configuration || {};
  settings = { ...settings, configuration };

  const snapshot = JSON.parse(
    JSON.stringify({ version: 2, workflow, steps, skills, postScripts, rankers, settings }, (_key, value) =>
      typeof value === 'bigint' ? value.toString() : value
    )
  );
  return {
    ...snapshot,
    canonicalJson: JSON.stringify(snapshot),
    sha256: createHash('sha256').update(JSON.stringify(snapshot)).digest('hex'),
  };
}

export function validateEvaluationGateOrder(scripts) {
  const orderedNames = [
    'pah-exploit-confirmation',
    'pah-gate25-production-exploitability',
    'pah-gate3-reportability',
    'pah-gate4-payability',
    'PAH Judge',
  ];
  let previous = -1;
  for (const script of scripts) {
    const name = script.name.replace(/ v2 evaluation$/, '');
    const index = orderedNames.indexOf(name);
    if (index < 0) continue;
    if (index < previous)
      throw new Error(
        'PAH post-scripts must follow verification, production, reportability, payability, then Judge order.'
      );
    previous = index;
  }
}
