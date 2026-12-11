import { createHash } from 'node:crypto';

export const TARGET_PROFILES = Object.freeze(['all', 'repository', 'web2', 'web3']);
export const REPOSITORY_HUNT_PROFILES = Object.freeze(['repository', 'web2', 'web3']);
export const LIVE_WEB_TARGET_KINDS = Object.freeze(['web_app', 'domain', 'domain_list']);

export function targetProfileForScan(targetKind, requestedProfile) {
  if (LIVE_WEB_TARGET_KINDS.includes(String(targetKind || ''))) return 'web2';
  const requested = String(requestedProfile || 'repository')
    .trim()
    .toLowerCase();
  return REPOSITORY_HUNT_PROFILES.includes(requested) ? requested : 'repository';
}

export function resourceSupportsTarget(resource, targetKind, targetProfile) {
  if (resource?.stale === true) return false;
  const profile = String(resource?.targetProfile ?? resource?.target_profile ?? 'all').toLowerCase();
  if (profile === 'all') return true;
  if (LIVE_WEB_TARGET_KINDS.includes(String(targetKind || ''))) return profile === 'web2';
  return profile === 'repository' || profile === targetProfile;
}

export function resourceSupportsScanSelection(resource, targetKind, targetProfile) {
  if (resource?.stale === true) return false;
  if (resourceSupportsTarget(resource, targetKind, targetProfile)) return true;
  if (isPahResource(resource)) return true;
  const resourceProfile = String(resource?.targetProfile ?? resource?.target_profile ?? 'all').toLowerCase();
  return resourceProfile === 'web3';
}

export function workflowSupportsScanSelection(workflow, targetKind, targetProfile) {
  if (workflow?.stale === true) return false;
  if (resourceSupportsTarget(workflow, targetKind, targetProfile)) return true;
  const workflowProfile = String(workflow?.targetProfile ?? workflow?.target_profile ?? 'all').toLowerCase();
  return targetKind === 'repository' && targetProfile === 'repository' && workflowProfile === 'web3';
}

function isPahResource(resource) {
  const slug = String(resource?.slug || '')
    .trim()
    .toLowerCase();
  const name = String(resource?.name || '')
    .trim()
    .toLowerCase();
  return slug.startsWith('pah-') || /^pah(?:\b|-)/.test(name);
}

export function filterResourcesForTarget(resources, targetKind, targetProfile) {
  return (Array.isArray(resources) ? resources : []).filter((resource) =>
    resourceSupportsTarget(resource, targetKind, targetProfile)
  );
}

export function resourceContentHash(parts) {
  return createHash('sha256').update(JSON.stringify(parts), 'utf8').digest('hex');
}

export function managedResourceMetadata({ targetProfile = 'all', resourceVersion = 1, sourceRevision, parts }) {
  return {
    targetProfile,
    managedBy: 'open-kritt',
    resourceVersion,
    sourceRevision,
    contentHash: resourceContentHash(parts),
    stale: false,
  };
}

export function customResourceMetadata({ targetProfile = 'all', resourceVersion = 1, parts }) {
  return {
    targetProfile,
    managedBy: 'custom',
    resourceVersion,
    sourceRevision: null,
    contentHash: resourceContentHash(parts),
    stale: false,
  };
}

// Upgrade only managed rows whose live content still matches their recorded
// hash. User-edited or legacy rows are left intact and marked for review.
export function managedResourceRefresh(
  existing,
  { currentParts, nextParts, targetProfile, sourceRevision, resourceVersion = 2 }
) {
  const currentHash = resourceContentHash(currentParts);
  const nextHash = resourceContentHash(nextParts);
  if (existing.managedBy === 'legacy' && currentHash === nextHash) {
    return {
      action: 'adopt',
      data: managedResourceMetadata({ targetProfile, resourceVersion, sourceRevision, parts: nextParts }),
    };
  }
  if (existing.managedBy !== 'open-kritt') {
    return { action: existing.managedBy === 'custom' ? 'preserve' : 'stale', data: { stale: true } };
  }
  if (!existing.contentHash || existing.contentHash !== currentHash) {
    return { action: 'stale', data: { stale: true } };
  }
  if (
    existing.contentHash === nextHash &&
    existing.sourceRevision === sourceRevision &&
    existing.targetProfile === targetProfile &&
    !existing.stale
  ) {
    return { action: 'unchanged' };
  }
  return {
    action: 'update',
    data: managedResourceMetadata({
      targetProfile,
      resourceVersion: Number(existing.resourceVersion || 1) + 1,
      sourceRevision,
      parts: nextParts,
    }),
  };
}
