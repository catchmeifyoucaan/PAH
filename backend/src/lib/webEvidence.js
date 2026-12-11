// Serialization for promoted live-target evidence.
//
// The engine writes a captured `web_validation` artifact for findings a
// deterministic validator confirms. A suggested curl command is not treated
// as an executed process command.
export const WEB_EVIDENCE_KINDS = ['runtime_execution', 'web_validation'];

function objectOrEmpty(value) {
  return value && typeof value === 'object' && !Array.isArray(value) ? value : {};
}

function vulnerabilitySummary(vulnerability) {
  if (!vulnerability) return null;
  const answer = objectOrEmpty(vulnerability.jsonAnswer);
  const post = objectOrEmpty(vulnerability.postScriptAnswer);
  return {
    id: vulnerability.id?.toString?.() ?? null,
    title: answer.summary || answer.title || null,
    severity: post.severity ?? null,
    location: answer.file_path ?? null,
    pahState: vulnerability.pahState ?? null,
  };
}

export function serializeEvidenceArtifact(artifact, vulnerability = null) {
  const payload = objectOrEmpty(artifact?.payload);
  const assertion = objectOrEmpty(payload.assertion);
  const command = Array.isArray(artifact?.command) ? artifact.command : null;
  return {
    id: artifact.id.toString(),
    scanId: artifact.scanId?.toString?.() ?? null,
    vulnerabilityId: artifact.vulnerabilityId?.toString?.() ?? null,
    kind: artifact.kind,
    proofType: payload.proofType ?? (artifact.kind === 'web_validation' ? 'web' : 'source_runtime'),
    status: artifact.status,
    producer: artifact.producer,
    repoCommit: artifact.repoCommit ?? null,
    vulnClass: payload.vuln_class ?? null,
    title: payload.title ?? null,
    url: payload.url ?? null,
    parameter: payload.parameter ?? null,
    confidence: payload.confidence ?? null,
    detail: payload.detail ?? null,
    decisive: Boolean(assertion.decisive),
    assertionReason: assertion.reason ?? payload.detail ?? null,
    replayCommand:
      payload.suggestedReplayCommand ?? payload.replayCommand ?? (command ? command.join(' ') : null),
    replayCommandKind: payload.suggestedReplayCommand ? 'suggested' : command ? 'recorded' : null,
    requestReplayPerformed: payload.requestReplayPerformed === true,
    command,
    exitCode: artifact.exitCode ?? null,
    requests: (Array.isArray(payload.requests) ? payload.requests : []).map((request) => ({
      url: request?.url ?? null,
      status: request?.status ?? null,
      length: request?.length ?? null,
      sha256: request?.sha256 ?? null,
      error: request?.error ?? null,
      bodyPreview: request?.body_preview ?? request?.bodyPreview ?? null,
    })),
    capturedAt: payload.captured_at ?? null,
    sha256: {
      stdout: artifact.stdoutSha256 ?? null,
      stderr: artifact.stderrSha256 ?? null,
      manifest: artifact.manifestSha256 ?? null,
    },
    artifactPath: artifact.artifactPath ?? null,
    insertedAt: artifact.insertedAt,
    verifiedAt: artifact.verifiedAt ?? null,
    vulnerability: vulnerabilitySummary(vulnerability),
  };
}
