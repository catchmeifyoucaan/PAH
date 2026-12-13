import { describe, expect, it } from 'vitest';
import {
  defaultAgentSkillIdsForTarget,
  defaultPostScriptIdsForTarget,
  resourcesForManualSelection,
  resourcesForTarget,
  workflowsForSelection,
} from './targetResources.js';

describe('target resource selection', () => {
  const workflows = [
    { id: 'general', name: 'external-flow-analysis', targetProfile: 'repository' },
    { id: 'cosmos', name: 'Cosmos ABCI Panic Halt Review', targetProfile: 'web3' },
    { id: 'pah', name: 'pah-full-audit', targetProfile: 'web3' },
    { id: 'stale', name: 'old-pah-full-audit', targetProfile: 'web3', stale: true },
  ];

  it('keeps General repository defaults profile aware while exposing Web3 workflows as specialized choices', () => {
    expect(resourcesForTarget(workflows, 'repository', 'repository').map(({ id }) => id)).toEqual(['general']);
    expect(workflowsForSelection(workflows, 'repository', 'repository').map(({ id }) => id)).toEqual([
      'general',
      'cosmos',
      'pah',
    ]);
  });

  it('keeps live Web2 workflow choices profile-specific', () => {
    expect(workflowsForSelection(workflows, 'web_app', 'web2').map(({ id }) => id)).toEqual([]);
  });

  it('shows PAH under every repository profile', () => {
    for (const profile of ['repository', 'web2', 'web3']) {
      expect(workflowsForSelection(workflows, 'repository', profile).map(({ id }) => id)).toContain('pah');
    }
  });

  it('selects the agreed PAH core scripts for a Web3 profile in execution order', () => {
    const scripts = [
      { id: 'judge', name: 'PAH Judge', targetProfile: 'web3' },
      { id: 'exploit', name: 'pah-exploit-confirmation', targetProfile: 'web3' },
      { id: 'gate25', name: 'pah-gate25-production-exploitability', targetProfile: 'web3' },
      { id: 'chain', name: 'pah-chain-composition', targetProfile: 'web3' },
      { id: 'report', name: 'pah-gate3-reportability', targetProfile: 'web3' },
      { id: 'shared', name: 'Shared Notes', targetProfile: 'all' },
    ];
    expect(defaultPostScriptIdsForTarget(scripts, 'repository', 'web3')).toEqual([
      'judge',
      'exploit',
      'gate25',
      'chain',
    ]);
  });

  it('preselects every compatible Web3 skill and excludes stale skills', () => {
    const skills = [
      { id: 'web3', targetProfile: 'web3' },
      { id: 'shared', targetProfile: 'all' },
      { id: 'stale', targetProfile: 'web3', stale: true },
      { id: 'web2', targetProfile: 'web2' },
    ];
    expect(defaultAgentSkillIdsForTarget(skills, 'repository', 'web3')).toEqual(['web3', 'shared']);
  });

  it('keeps Web3 resources manually selectable across hunt profiles', () => {
    const resources = [
      { id: 'web3', targetProfile: 'web3' },
      { id: 'web2', targetProfile: 'web2' },
      { id: 'stale', targetProfile: 'web3', stale: true },
    ];
    expect(resourcesForManualSelection(resources, 'repository', 'repository').map(({ id }) => id)).toEqual(['web3']);
    expect(resourcesForManualSelection(resources, 'repository', 'web2').map(({ id }) => id)).toEqual(['web3', 'web2']);
    expect(resourcesForManualSelection(resources, 'web_app', 'web2').map(({ id }) => id)).toEqual(['web3', 'web2']);
  });
});
