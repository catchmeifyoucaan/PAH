export const REPOSITORY_PROFILES = Object.freeze([
  ['repository', 'General source code'],
  ['web2', 'Web2 application source'],
  ['web3', 'Web3 / smart contracts'],
]);

export function scanTargetProfile(targetKind, repositoryProfile = 'repository') {
  return targetKind === 'repository' ? repositoryProfile : 'web2';
}

export function targetResourceMatches(resource, targetKind, profile) {
  if (resource?.stale === true) return false;
  const resourceProfile = String(resource?.targetProfile || 'all').toLowerCase();
  if (resourceProfile === 'all') return true;
  if (targetKind !== 'repository') return resourceProfile === 'web2';
  return resourceProfile === 'repository' || resourceProfile === profile;
}

function resourceProfile(resource) {
  return String(resource?.targetProfile || 'all').toLowerCase();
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

export function resourcesForManualSelection(resources, targetKind, profile) {
  return (Array.isArray(resources) ? resources : []).filter((resource) => {
    if (resource?.stale === true) return false;
    if (isPahResource(resource)) return true;
    if (resourceProfile(resource) === 'web3') return true;
    return targetResourceMatches(resource, targetKind, profile);
  });
}

export function workflowsForSelection(workflows, targetKind, profile) {
  return (Array.isArray(workflows) ? workflows : []).filter((workflow) => {
    if (workflow?.stale === true) return false;
    if (targetResourceMatches(workflow, targetKind, profile)) return true;
    return targetKind === 'repository' && resourceProfile(workflow) === 'web3';
  });
}

export function defaultAgentSkillIdsForTarget(skills, targetKind, profile) {
  if (profile === 'web3') {
    const compatible = resourcesForTarget(skills, targetKind, profile);
    const families = ['pashov-solidity-auditor', 'pashov-xray', 'pashov-fizz'];
    const pashovFamily = (slug) =>
      families.find((candidate) => {
        const value = String(slug || '');
        return value === candidate || value.startsWith(`${candidate}-v`) || value.startsWith(`${candidate}-official-`);
      });
    const latestPashov = new Map();
    for (const skill of compatible) {
      const family = pashovFamily(skill.slug);
      if (!family || skill.managedBy !== 'open-kritt') continue;
      const previous = latestPashov.get(family);
      if (
        !previous ||
        Number(skill.resourceVersion || 1) > Number(previous.resourceVersion || 1) ||
        (Number(skill.resourceVersion || 1) === Number(previous.resourceVersion || 1) &&
          String(skill.id).localeCompare(String(previous.id), undefined, { numeric: true }) > 0)
      )
        latestPashov.set(family, skill);
    }
    return compatible
      .filter((skill) => {
        const family = pashovFamily(skill.slug);
        if (!family) return true;
        if (family === 'pashov-fizz') return false;
        const latest = latestPashov.get(family);
        return latest ? latest.id === skill.id : true;
      })
      .map((skill) => skill.id);
  }
  if (profile !== 'web2') return [];
  const latest = new Map();
  for (const skill of resourcesForTarget(skills, targetKind, profile)) {
    if (skill.managedBy !== 'open-kritt' || !String(skill.slug || '').startsWith('web2-')) continue;
    const family = String(skill.slug).replace(/-v\d+$/, '');
    const current = latest.get(family);
    if (!current || Number(skill.resourceVersion || 1) > Number(current.resourceVersion || 1))
      latest.set(family, skill);
  }
  return [...latest.values()].map((skill) => skill.id);
}

export function resourcesForTarget(resources, targetKind, profile) {
  return (Array.isArray(resources) ? resources : []).filter((resource) =>
    targetResourceMatches(resource, targetKind, profile)
  );
}

export function defaultWorkflowForTarget(workflows, profile, requestedId = '') {
  const items = Array.isArray(workflows) ? workflows : [];
  const matches = workflowsForSelection(items, 'repository', profile);
  if (requestedId && matches.some((workflow) => workflow.id === requestedId)) return requestedId;
  const exactDefault = matches.find((workflow) => workflow.targetProfile === profile && workflow.isDefault);
  if (exactDefault) return exactDefault.id;
  const defaultWorkflow = matches.find((workflow) => workflow.isDefault);
  if (defaultWorkflow) return defaultWorkflow.id;
  const preferred = profile === 'web3' ? 'pah-full-audit' : 'external-flow-analysis';
  return matches.find((workflow) => workflow.name === preferred)?.id || matches[0]?.id || '';
}

export function defaultPostScriptForTarget(resources, targetKind, profile) {
  const matches = resourcesForTarget(resources, targetKind, profile);
  const defaultWebScripts = matches
    .filter((item) => item.managedBy === 'open-kritt' && /^Web2 evidence quality gate v\d+$/i.test(item.name || ''))
    .sort((a, b) => Number(b.resourceVersion || 1) - Number(a.resourceVersion || 1));
  if (profile === 'web2' && defaultWebScripts.length) return defaultWebScripts[0].id;
  const preferred =
    profile === 'web2' ? 'Web2 evidence quality gate v1' : profile === 'web3' ? 'PAH Judge' : 'Report Creator';
  return (
    matches.find((item) => item.name === preferred)?.id ||
    matches.find((item) => item.targetProfile === profile)?.id ||
    matches[0]?.id ||
    ''
  );
}

export function defaultPostScriptIdsForTarget(resources, targetKind, profile) {
  const matches = resourcesForTarget(resources, targetKind, profile);
  if (profile === 'web3') {
    const preferredNames = [
      'pah judge',
      'pah-exploit-confirmation',
      'pah-gate25-production-exploitability',
      'pah-chain-composition',
    ];
    const preferred = new Map(
      matches.map((item) => [
        String(item.name || '')
          .trim()
          .toLowerCase(),
        item,
      ])
    );
    const core = preferredNames
      .map((name) => preferred.get(name))
      .filter(Boolean)
      .map((item) => item.id);
    if (core.length) return core;
  }
  return [defaultPostScriptForTarget(matches, targetKind, profile)].filter(Boolean);
}

export function defaultRankerIdsForTarget(resources, targetKind, profile) {
  return resourcesForTarget(resources, targetKind, profile)
    .filter((ranker) => ranker.isDefault)
    .map((ranker) => ranker.id);
}
