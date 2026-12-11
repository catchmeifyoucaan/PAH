import { isValidGithubRepoInput, LOCAL_SNAPSHOT_REVISION, normalizeGithubRepo } from './constants.js';

const FULL_COMMIT = /^(?:[\da-f]{40}|[\da-f]{64})$/i;

function githubRepositoryUrl(repoFull) {
  const slug = normalizeGithubRepo(repoFull);
  if (!isValidGithubRepoInput(slug) || slug.split('/').some((part) => part === '.' || part === '..')) return null;
  return `https://github.com/${slug}`;
}

function locationPath(rawPath) {
  if (typeof rawPath !== 'string' || /[\p{Cc}\p{Cs}]/u.test(rawPath)) return null;
  const path = rawPath
    .replaceAll('\\', '/')
    .replace(/^\/workspace\//, '')
    .replace(/^(?:\.\/)+/, '');
  if (/^[a-z]:/i.test(path)) return null;
  const segments = path.split('/');
  if (segments.some((part) => !part || part === '.' || part === '..')) return null;
  return segments.map(encodeURIComponent).join('/');
}

export function findingExecution(scan, metadata) {
  const local = scan.repoKind === 'local';
  const recorded = metadata?.checkedOutCommit;
  return {
    revision: !local && FULL_COMMIT.test(recorded ?? '') ? recorded : null,
    localSnapshot: local && recorded === LOCAL_SNAPSHOT_REVISION,
    stepId: metadata?.stepId?.toString() ?? null,
    model: metadata?.model ?? null,
    modelProvider: metadata?.modelProvider ?? null,
    harness: metadata?.harness ?? null,
  };
}

export function findingSource(scan, metadata, answer) {
  if (!scan) return null;
  if (answer?.source === 'web_campaign') {
    let targetUrl = null;
    try {
      const parsed = new URL(String(answer.url || answer.location || ''));
      if (['http:', 'https:'].includes(parsed.protocol) && !parsed.username && !parsed.password) {
        const names = [...new Set(parsed.searchParams.keys())];
        parsed.search = '';
        for (const name of names) parsed.searchParams.append(name, '');
        targetUrl = parsed.toString();
      }
    } catch {
      targetUrl = null;
    }
    const task = answer.source_task && typeof answer.source_task === 'object' ? answer.source_task : {};
    return {
      kind: 'web_campaign',
      schemaVersion: Number.isInteger(answer.web_finding_schema_version) ? answer.web_finding_schema_version : null,
      targetKind: scan.targetKind ?? null,
      targetUrl,
      taskId: /^\d+$/.test(String(task.id || '')) ? String(task.id) : null,
      vulnerabilityClass:
        String(task.vulnerability_class || answer.vuln_class || answer.vulnerability_type || '') || null,
      authProfile: String(task.auth_profile || answer.auth_profile || 'none'),
      routeCount: Number.isInteger(task.route_count) && task.route_count >= 0 ? task.route_count : null,
      model: metadata?.model ?? null,
      modelProvider: metadata?.modelProvider ?? null,
      harness: metadata?.harness ?? null,
      validation: String(answer.validation || 'unverified'),
      evidenceArtifact:
        answer.evidence_artifact && typeof answer.evidence_artifact === 'object'
          ? {
              availability: String(answer.evidence_artifact.availability || 'unknown'),
              sha256: /^[a-f0-9]{64}$/i.test(String(answer.evidence_artifact.sha256 || ''))
                ? String(answer.evidence_artifact.sha256)
                : null,
            }
          : null,
    };
  }
  const execution = findingExecution(scan, metadata);
  const { revision } = execution;
  const remote = (scan.repoKind ?? 'remote') === 'remote';
  const repositoryUrl = remote ? githubRepositoryUrl(scan.repoFull) : null;
  const revisionUrl = repositoryUrl && revision ? `${repositoryUrl}/commit/${revision}` : null;
  // A workspace path can point into a dependency checkout when dependencies are configured.
  const hasDependencies = scan.dependencies?.length > 0 || scan.dependenciesDetail?.length > 0;
  const path = revisionUrl && !hasDependencies ? locationPath(answer?.file_path) : null;
  const lineValue = answer?.line;
  const line = typeof lineValue === 'string' && /^\d+$/.test(lineValue) ? Number(lineValue) : lineValue;
  const anchor = Number.isSafeInteger(line) && line > 0 ? `#L${line}` : '';

  return {
    ...execution,
    repository: scan.repoFull,
    revisionUrl,
    locationUrl: path ? `${repositoryUrl}/blob/${revision}/${path}${anchor}` : null,
  };
}
