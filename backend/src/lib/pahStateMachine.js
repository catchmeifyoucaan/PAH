export const PAH_STATES = Object.freeze([
  'candidate',
  'static_signal',
  'runtime_confirmed',
  'production_exploitable',
  'reportable',
  'payable',
  'submission_ready',
]);

export const PAH_TERMINAL_STATES = Object.freeze(['rejected', 'research_lead', 'by_design', 'parked_advisory']);

export const PAH_VALID_FORWARD = Object.freeze({
  candidate: Object.freeze(['static_signal', ...PAH_TERMINAL_STATES]),
  static_signal: Object.freeze(['runtime_confirmed', ...PAH_TERMINAL_STATES]),
  runtime_confirmed: Object.freeze(['production_exploitable', ...PAH_TERMINAL_STATES]),
  production_exploitable: Object.freeze(['reportable', ...PAH_TERMINAL_STATES]),
  reportable: Object.freeze(['payable', ...PAH_TERMINAL_STATES]),
  payable: Object.freeze(['submission_ready', ...PAH_TERMINAL_STATES]),
  submission_ready: Object.freeze([...PAH_TERMINAL_STATES]),
});

export const PAH_ARTIFACT_KINDS = Object.freeze({
  static_signal: 'static_signal',
  runtime_confirmed: Object.freeze(['runtime_execution', 'web_validation']),
  production_exploitable: 'production_path',
  reportable: 'reportability',
  payable: 'payability',
  submission_ready: 'submission_bundle',
});

const FORBIDDEN_PRODUCTION_CHEATCODES = Object.freeze([
  /\bvm\.store\b/i,
  /\bvm\.etch\b/i,
  /\bvm\.mockCall\b/i,
  /\bvm\.deal\b/i,
  /\bdeal\s*\(/i,
  /\bhoax\s*\(/i,
]);

function objectValue(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function nonEmptyString(value) {
  return typeof value === 'string' && value.trim().length > 0;
}

function positiveId(value) {
  return /^\d+$/.test(String(value || '')) && BigInt(value) > 0n;
}

function requiredFields(artifact, fields) {
  return fields.filter((field) => artifact[field] === undefined || artifact[field] === null);
}

export function validatePahTransition(currentState, targetState, { allowDirectRuntimeProof = false } = {}) {
  const current = `${currentState || ''}`.toLowerCase();
  const target = `${targetState || ''}`.toLowerCase();
  if (!current || !target) return { valid: false, error: 'Current state and target state are required.' };
  if (!PAH_STATES.includes(current) && !PAH_TERMINAL_STATES.includes(current)) {
    return { valid: false, error: `Unknown current state: ${currentState}` };
  }
  if (!PAH_STATES.includes(target) && !PAH_TERMINAL_STATES.includes(target)) {
    return { valid: false, error: `Unknown target state: ${targetState}` };
  }
  if (PAH_TERMINAL_STATES.includes(current)) {
    return { valid: false, error: `Cannot transition from terminal state: ${currentState}` };
  }
  const validTargets = [...(PAH_VALID_FORWARD[current] || [])];
  if (current === 'candidate' && target === 'runtime_confirmed' && allowDirectRuntimeProof) {
    validTargets.push('runtime_confirmed');
  }
  if (!validTargets.includes(target)) {
    return {
      valid: false,
      error: `Cannot transition from ${currentState} to ${targetState}. Valid targets: ${validTargets.join(', ')}`,
    };
  }
  return { valid: true, currentState: current, targetState: target };
}

export function validateRuntimeArtifact(artifact) {
  if (!objectValue(artifact)) return { valid: false, error: 'Runtime artifact must be an object.' };
  const missing = requiredFields(artifact, [
    'artifactVersion',
    'kind',
    'status',
    'scanId',
    'vulnerabilityId',
    'metadataId',
    'repoCommit',
    'command',
    'exitCode',
    'stdoutSha256',
    'stderrSha256',
    'manifestSha256',
  ]);
  if (missing.length) return { valid: false, error: `Runtime artifact is missing: ${missing.join(', ')}.` };
  if (artifact.kind !== 'runtime_execution') {
    return { valid: false, error: 'Runtime artifact kind must be runtime_execution.' };
  }
  if (artifact.status !== 'verified') {
    return { valid: false, error: 'Runtime artifact must have verified status.' };
  }
  if (!Array.isArray(artifact.command) || artifact.command.length === 0 || !artifact.command.every(nonEmptyString)) {
    return { valid: false, error: 'Runtime artifact command must be a non-empty string array.' };
  }
  if (artifact.exitCode !== 0) return { valid: false, error: 'Runtime confirmation requires exitCode 0.' };
  if (!artifact.assertion || artifact.assertion.decisive !== true) {
    return { valid: false, error: 'Runtime confirmation requires an independently verified decisive assertion.' };
  }
  if (!nonEmptyString(artifact.replayCommand)) {
    return { valid: false, error: 'Runtime artifact requires a replayCommand.' };
  }
  return { valid: true };
}

export function validateWebValidationArtifact(artifact) {
  if (!objectValue(artifact)) return { valid: false, error: 'Web validation artifact must be an object.' };
  const missing = requiredFields(artifact, [
    'artifactVersion',
    'kind',
    'status',
    'scanId',
    'vulnerabilityId',
    'metadataId',
    'repoCommit',
    'verificationMethod',
    'validatorStatus',
    'requestReplayPerformed',
    'independentReplay',
    'manifestAlgorithm',
    'vulnClass',
    'captured_at',
    'requests',
    'assertion',
    'proof',
    'manifestSha256',
  ]);
  if (missing.length) return { valid: false, error: `Web validation artifact is missing: ${missing.join(', ')}.` };
  if (artifact.kind !== 'web_validation' || artifact.status !== 'captured') {
    return { valid: false, error: 'Web validation evidence must be captured and have kind web_validation.' };
  }
  if (artifact.verificationMethod !== 'deterministic_web_validator' || artifact.validatorStatus !== 'confirmed') {
    return { valid: false, error: 'Web validation requires a confirmed deterministic validator result.' };
  }
  if (artifact.requestReplayPerformed !== true || artifact.independentReplay !== true) {
    return { valid: false, error: 'Web runtime confirmation requires an executed independent replay.' };
  }
  if (artifact.manifestAlgorithm !== 'sha256-json-v1') {
    return { valid: false, error: 'Web validation artifact uses an unsupported evidence manifest.' };
  }
  const proofTypeByClass = {
    open_redirect: 'http_redirect',
    xss: 'browser_execution',
    ssrf: 'oast_callback',
    idor: 'controlled_role_marker',
    access_control: 'controlled_role_marker',
  };
  const expectedProof = proofTypeByClass[String(artifact.vulnClass || '').toLowerCase()];
  if (
    !expectedProof ||
    !objectValue(artifact.proof) ||
    artifact.proof.confirmed !== true ||
    artifact.proof.type !== expectedProof
  ) {
    return {
      valid: false,
      error: 'Web runtime confirmation requires class-specific structured proof from the deterministic validator.',
    };
  }
  if (artifact.repoCommit !== 'LIVE_TARGET') {
    return { valid: false, error: 'Web validation artifacts must identify a live target.' };
  }
  if (!Array.isArray(artifact.requests) || artifact.requests.length === 0) {
    return { valid: false, error: 'Web validation requires at least one captured request.' };
  }
  if (
    artifact.requests.some(
      (request) =>
        !objectValue(request) ||
        !nonEmptyString(request.url) ||
        !(
          (Number.isInteger(request.status) && request.status >= 100 && request.status <= 599) ||
          nonEmptyString(request.error)
        )
    )
  ) {
    return {
      valid: false,
      error: 'Every web validation request must include a URL and an HTTP status or transport error.',
    };
  }
  if (
    !objectValue(artifact.assertion) ||
    artifact.assertion.decisive !== true ||
    !nonEmptyString(artifact.assertion.reason)
  ) {
    return { valid: false, error: 'Web validation requires a decisive assertion with a reason.' };
  }
  if (!/^[a-f0-9]{64}$/i.test(String(artifact.manifestSha256))) {
    return { valid: false, error: 'Web validation requires a SHA-256 manifest hash.' };
  }
  return { valid: true };
}

export function validateProductionArtifact(artifact) {
  if (!objectValue(artifact)) return { valid: false, error: 'Production-path artifact must be an object.' };
  if (artifact.proofType === 'web') {
    const missing = requiredFields(artifact, [
      'artifactVersion',
      'kind',
      'status',
      'webValidationArtifactId',
      'targetUrl',
      'targetEnvironment',
      'attackerRole',
      'impactSummary',
      'preconditions',
      'webExploitPath',
      'operatorAttestation',
    ]);
    if (missing.length)
      return { valid: false, error: `Web production-path artifact is missing: ${missing.join(', ')}.` };
    if (artifact.kind !== 'production_path' || artifact.status !== 'verified') {
      return { valid: false, error: 'Web production-path evidence must be verified and have kind production_path.' };
    }
    if (!positiveId(artifact.webValidationArtifactId) || artifact.verdict !== 'PRODUCTION_EXPLOITABLE') {
      return {
        valid: false,
        error: 'Web production-path evidence must link deterministic web validation and use PRODUCTION_EXPLOITABLE.',
      };
    }
    if (
      artifact.targetEnvironment !== 'production' ||
      !nonEmptyString(artifact.targetUrl) ||
      !nonEmptyString(artifact.attackerRole) ||
      !nonEmptyString(artifact.impactSummary) ||
      !nonEmptyString(artifact.webExploitPath) ||
      !nonEmptyString(artifact.operatorAttestation)
    ) {
      return {
        valid: false,
        error:
          'Web production-path evidence requires a target URL, role, impact, exploit path, and operator attestation.',
      };
    }
    if (
      !Array.isArray(artifact.preconditions) ||
      artifact.preconditions.length === 0 ||
      artifact.preconditions.some(
        (item) => !objectValue(item) || item.isReachable !== true || !nonEmptyString(item.description)
      )
    ) {
      return { valid: false, error: 'Every web production precondition must be described and explicitly reachable.' };
    }
    return { valid: true };
  }
  const missing = requiredFields(artifact, [
    'artifactVersion',
    'kind',
    'status',
    'runtimeArtifactId',
    'verdict',
    'preconditions',
    'productionChain',
    'forkContext',
  ]);
  if (missing.length) return { valid: false, error: `Production-path artifact is missing: ${missing.join(', ')}.` };
  if (artifact.kind !== 'production_path' || artifact.status !== 'verified') {
    return { valid: false, error: 'Production-path artifact must be verified and have kind production_path.' };
  }
  if (!positiveId(artifact.runtimeArtifactId)) {
    return { valid: false, error: 'Production-path artifact must reference a verified runtime artifact ID.' };
  }
  if (artifact.verdict !== 'PRODUCTION_EXPLOITABLE') {
    return { valid: false, error: 'Production promotion requires verdict PRODUCTION_EXPLOITABLE.' };
  }
  if (!Array.isArray(artifact.preconditions) || artifact.preconditions.length === 0) {
    return { valid: false, error: 'Production-path artifact requires explicit preconditions.' };
  }
  if (
    artifact.preconditions.some(
      (item) => !objectValue(item) || (item.isReachable !== true && item.is_reachable !== true)
    )
  ) {
    return { valid: false, error: 'Every production precondition must be explicitly reachable.' };
  }
  const serialized = JSON.stringify(artifact);
  const forbidden = FORBIDDEN_PRODUCTION_CHEATCODES.find((pattern) => pattern.test(serialized));
  if (forbidden) return { valid: false, error: `Production-path artifact contains forbidden evidence: ${forbidden}.` };
  return { valid: true };
}

export function validateReportabilityArtifact(artifact) {
  if (!objectValue(artifact)) return { valid: false, error: 'Reportability artifact must be an object.' };
  if (artifact.kind !== 'reportability' || artifact.status !== 'verified') {
    return { valid: false, error: 'Reportability artifact must be verified and have kind reportability.' };
  }
  if (!positiveId(artifact.programSnapshotId) || artifact.reportabilityVerdict !== 'REPORTABLE') {
    return { valid: false, error: 'Reportability requires a concrete program snapshot and REPORTABLE verdict.' };
  }
  if (artifact.proofType === 'web') {
    if (!positiveId(artifact.productionPathArtifactId) || !nonEmptyString(artifact.operatorAttestation)) {
      return {
        valid: false,
        error: 'Web reportability must link a Web2 production-path artifact and include operator attestation.',
      };
    }
    const requiredChecks = Array.from({ length: 9 }, (_, index) => `W-${String(index + 1).padStart(3, '0')}`);
    if (
      !objectValue(artifact.checklist) ||
      requiredChecks.some((key) => {
        const check = artifact.checklist[key];
        return (
          !objectValue(check) ||
          check.status !== true ||
          !nonEmptyString(check.reasoning) ||
          !nonEmptyString(check.citation)
        );
      })
    ) {
      return { valid: false, error: 'All W-001 through W-009 checks require true status, reasoning, and citation.' };
    }
    const reviews = Object.values(artifact.adversarialReview || {});
    if (reviews.length !== 5 || reviews.some((review) => !objectValue(review) || review.survived !== true)) {
      return { valid: false, error: 'All five Web2 adversarial report checks must be present and survived.' };
    }
    return { valid: true };
  }
  const requiredChecks = Array.from({ length: 9 }, (_, index) => `R-${String(index + 1).padStart(3, '0')}`);
  if (
    !objectValue(artifact.checklist) ||
    requiredChecks.some((key) => {
      const check = artifact.checklist[key];
      return (
        !objectValue(check) ||
        check.status !== true ||
        !nonEmptyString(check.reasoning) ||
        !nonEmptyString(check.citation)
      );
    })
  ) {
    return { valid: false, error: 'All R-001 through R-009 checks require true status, reasoning, and citation.' };
  }
  const reviews = Object.values(artifact.adversarialReview || {});
  if (reviews.length !== 5 || reviews.some((review) => !objectValue(review) || review.survived !== true)) {
    return { valid: false, error: 'All five adversarial kill-path reviews must be present and survived.' };
  }
  return { valid: true };
}

export function validatePayabilityArtifact(artifact) {
  if (!objectValue(artifact)) return { valid: false, error: 'Payability artifact must be an object.' };
  if (artifact.kind !== 'payability' || artifact.status !== 'verified') {
    return { valid: false, error: 'Payability artifact must be verified and have kind payability.' };
  }
  if (
    !positiveId(artifact.programSnapshotId) ||
    !['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].includes(artifact.payoutVerdict)
  ) {
    return { valid: false, error: 'Payability requires a program snapshot and a payable severity verdict.' };
  }
  if (
    !objectValue(artifact.severityGridUsed) ||
    artifact.meetsMinPayout !== true ||
    artifact.meetsPocRequirement !== true
  ) {
    return { valid: false, error: 'Payability requires a severity grid and satisfied payout and PoC requirements.' };
  }
  if (
    artifact.proofType === 'web' &&
    (!positiveId(artifact.reportabilityArtifactId) || !nonEmptyString(artifact.operatorAttestation))
  ) {
    return {
      valid: false,
      error: 'Web payability must link a Web2 reportability artifact and include operator attestation.',
    };
  }
  return { valid: true };
}

export function validateChainArtifact(artifact) {
  const runtime = validateRuntimeArtifact({ ...artifact, kind: 'runtime_execution' });
  if (!runtime.valid) return runtime;
  if (
    artifact.kind !== 'chain_execution' ||
    !Array.isArray(artifact.vulnerabilityIds) ||
    artifact.vulnerabilityIds.length < 2
  ) {
    return {
      valid: false,
      error: 'A confirmed chain requires a chain_execution artifact linking at least two findings.',
    };
  }
  return { valid: true };
}

export function validatePahArtifact(targetState, artifact) {
  const target = `${targetState || ''}`.toLowerCase();
  if (PAH_TERMINAL_STATES.includes(target)) {
    if (!objectValue(artifact) || !nonEmptyString(artifact.reason)) {
      return { valid: false, error: 'Terminal demotions require an artifact with a concrete reason.' };
    }
    return { valid: true };
  }
  if (!objectValue(artifact)) return { valid: false, error: `State ${target} requires an artifact object.` };
  if (target === 'runtime_confirmed') {
    return artifact.kind === 'web_validation'
      ? validateWebValidationArtifact(artifact)
      : validateRuntimeArtifact(artifact);
  }
  if (target === 'production_exploitable') return validateProductionArtifact(artifact);
  if (target === 'reportable') return validateReportabilityArtifact(artifact);
  if (target === 'payable') return validatePayabilityArtifact(artifact);
  if (target === 'submission_ready') {
    if (
      artifact.kind !== 'submission_bundle' ||
      artifact.status !== 'verified' ||
      !Array.isArray(artifact.priorArtifactIds) ||
      artifact.priorArtifactIds.length < (artifact.proofType === 'web' ? 4 : 5) ||
      !artifact.priorArtifactIds.every(positiveId)
    ) {
      return {
        valid: false,
        error: 'Submission readiness requires a verified bundle referencing every prior artifact.',
      };
    }
    return { valid: true };
  }
  const expectedKind = PAH_ARTIFACT_KINDS[target];
  const expectedKinds = Array.isArray(expectedKind) ? expectedKind : expectedKind ? [expectedKind] : [];
  if (expectedKinds.length && (!expectedKinds.includes(artifact.kind) || artifact.status !== 'verified')) {
    return { valid: false, error: `State ${target} requires a verified ${expectedKinds.join(' or ')} artifact.` };
  }
  return { valid: true };
}
