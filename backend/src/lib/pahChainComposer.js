/**
 * PAH Chain Composition Engine — Phase 6
 *
 * Inspired by real-world exploit chains (the Nomad bridge collapse required
 * 3+ conditions; the Euler flash loan exploit combined donation + price
 * manipulation + liquidation), and the PAH state machine principle that
 * "Low + Low = Critical if composable."
 *
 * This engine:
 *   1. Scans all runtime_confirmed findings in a campaign
 *   2. Analyzes them for composability (shared state, dependency ordering,
 *      precondition chains, economic preconditions)
 *   3. Proposes compound exploit chains
 *   4. Scores chains by severity multiplier and feasibility
 *
 * A chain is valid when:
 *   - Each finding's postcondition satisfies the next finding's precondition
 *   - The combined exploit fits within a single transaction or atomic MEV bundle
 *   - All preconditions are independently reachable (no cheating with vm.store)
 */
import { prisma } from '../db.js';

// ── Precondition/Postcondition Analysis ──────────────────────────────────────

/**
 * Known vulnerability classes that commonly compose.
 * Maps from a finding's characteristics to what it can compose with.
 */
const COMPOSABILITY_PATTERNS = Object.freeze([
  {
    // Flash loan + price manipulation + liquidation = critical
    pattern: 'flash_loan_price_oracle',
    required: ['flash_loan', 'price_oracle_manipulation', 'liquidation'],
    chainLabel: 'Flash Loan Price Oracle Manipulation → Liquidation',
    severityMultiplier: 2.5,
    description: 'Flash loan enables price oracle manipulation, which enables profitable liquidation of positions.',
  },
  {
    // Access control + critical function = critical
    pattern: 'access_control_bypass',
    required: ['access_control', 'critical_function'],
    chainLabel: 'Access Control Bypass → Critical Function',
    severityMultiplier: 2.0,
    description: 'Access control bypass unlocks a privileged function that should be restricted.',
  },
  {
    // Reentrancy + balance update = critical
    pattern: 'reentrancy_drain',
    required: ['reentrancy', 'balance_update'],
    chainLabel: 'Reentrancy → Balance Drain',
    severityMultiplier: 2.0,
    description: 'Reentrancy vulnerability combined with a state update after external call allows draining funds.',
  },
  {
    // Donation + share inflation = high
    pattern: 'donation_inflation',
    required: ['donation', 'share_price_inflation'],
    chainLabel: 'Donation → Share Price Inflation',
    severityMultiplier: 1.8,
    description: 'Donation to the pool inflates share price, enabling withdrawal of more than deposited.',
  },
  {
    // Depeg + oracle staleness = high
    pattern: 'depeg_oracle',
    required: ['depeg_asset', 'oracle_staleness'],
    chainLabel: 'Asset Depeg → Stale Oracle Exploitation',
    severityMultiplier: 1.5,
    description: 'A depegged asset combined with stale oracle prices enables arbitrage at wrong prices.',
  },
  {
    // Withdrawal + frontrun = medium
    pattern: 'withdrawal_frontrun',
    required: ['withdrawal_delay', 'frontrun_capable'],
    chainLabel: 'Withdrawal Delay → Frontrunning',
    severityMultiplier: 1.3,
    description: 'Withdrawal delay combined with mempool visibility allows frontrunning withdrawals.',
  },
  {
    // Governance + timelock bypass = critical
    pattern: 'governance_timelock',
    required: ['governance_control', 'timelock_bypass'],
    chainLabel: 'Governance Control → Timelock Bypass',
    severityMultiplier: 2.5,
    description: 'Governance control combined with timelock bypass allows instant malicious upgrades.',
  },
  {
    // Cross-chain + replay = critical
    pattern: 'cross_chain_replay',
    required: ['cross_chain', 'signature_replay'],
    chainLabel: 'Cross-Chain Message → Signature Replay',
    severityMultiplier: 2.0,
    description: 'Cross-chain message verification bypass enables replaying the same message on multiple chains.',
  },
]);

// ── Finding Classification ───────────────────────────────────────────────────

/**
 * Classify a vulnerability into known composability categories
 * based on its JSON answer and title/description.
 */
function classifyFinding(vulnerability) {
  const json = vulnerability.jsonAnswer || {};
  const title = ((json.title || '') + ' ' + (json.description || '')).toLowerCase();
  const categories = [];

  // Flash loan
  if (/\bflash\s*loans?\b|\bflashloan\b/i.test(title)) categories.push('flash_loan');

  // Price oracle manipulation
  if (/\boracle\b.*\bmanipulat|\bprice\b.*\bmanipulat|\btwap\b.*\bmanipulat/i.test(title))
    categories.push('price_oracle_manipulation');

  // Access control
  if (/\baccess\b.*\bcontrol|\bauthoriz|\bpermission|\bonlyowner|\bonlyrole/i.test(title))
    categories.push('access_control');

  // Critical function exposure
  if (/\bcritical\b.*\bfunction|\bmint\b|\bburn\b|\bwithdraw\b.*\bany|\bupgrade\b/i.test(title))
    categories.push('critical_function');

  // Reentrancy
  if (/\breentran|\bcallback\b|\bexternal\b.*\bcall\b.*\bstate\b/i.test(title)) categories.push('reentrancy');

  // Balance/state update issues
  if (/\bbalance\b.*\bupdate|CEI\b|checks. effets. interactions/i.test(title)) categories.push('balance_update');

  // Donation
  if (/\bdonat/i.test(title)) categories.push('donation');

  // Share price / inflation
  if (/\bshare\b.*\bpric|\binflat|\bexchange\b.*\brat/i.test(title)) categories.push('share_price_inflation');

  // Depeg
  if (/\bdepeg|\bpegb|\bstable\b.*\bdeviation/i.test(title)) categories.push('depeg_asset');

  // Oracle staleness
  if (/\boracle\b.*\bstale|\bstale\b.*\boracle|\boracle\b.*\bdelay/i.test(title)) categories.push('oracle_staleness');

  // Withdrawal delay
  if (/\bwithdraw\b.*\bdelay|\blocking\b.*\bperiod|\btimelock\b.*\bwithdraw/i.test(title))
    categories.push('withdrawal_delay');

  // Frontrunning
  if (/\bfront\s*run\b|\bmempool\b|\bmev\b|\bslippage\b.*\bprotect/i.test(title)) categories.push('frontrun_capable');

  // Governance
  if (/\bgovernance\b|\bdao\b|\bproposal\b|\bvoting\b/i.test(title)) categories.push('governance_control');

  // Timelock
  if (/\btimelock\b|\bdelay\b.*\bexecut|\bqueue\b.*\bproposal/i.test(title)) categories.push('timelock_bypass');

  // Cross-chain
  if (/\bcross\s*chain\b|\bbridge\b|\brelay\b|\bmessage\b.*\bpass/i.test(title)) categories.push('cross_chain');

  // Signature replay
  if (/\bsignature\b.*\breplay|\bnonce\b.*\breuse|\bsig\b.*\breplay/i.test(title)) categories.push('signature_replay');

  // Liquidation
  if (/\bliquidat/i.test(title)) categories.push('liquidation');

  // Economic precondition
  if (/\beconomic\b|\bprecondition\b|\bcapital\b|\bprofit/i.test(title)) categories.push('economic');

  return categories;
}

// ── Chain Scoring ────────────────────────────────────────────────────────────

function scoreChain(findings, pattern) {
  if (findings.length < 2) return null;

  const severityMap = { critical: 4, high: 3, medium: 2, low: 1, informational: 0 };
  const maxSeverity = Math.max(...findings.map((f) => severityMap[(f.jsonAnswer?.severity || 'low').toLowerCase()] || 0));
  const avgSeverity = findings.reduce((s, f) => s + (severityMap[(f.jsonAnswer?.severity || 'low').toLowerCase()] || 0), 0) / findings.length;

  const combinedScore = Math.round(Math.min(4, avgSeverity * pattern.severityMultiplier));
  const severityLabels = ['informational', 'low', 'medium', 'high', 'critical'];
  const combinedSeverity = severityLabels[combinedScore] || 'critical';

  return {
    combinedSeverity,
    combinedScore,
    avgSeverity,
    maxSeverity,
    multiplier: pattern.severityMultiplier,
    estimatedPayoutMultiplier: pattern.severityMultiplier > 2 ? '2-3x base bounty' : '1.5-2x base bounty',
  };
}

// ── Main Composition Engine ──────────────────────────────────────────────────

/**
 * Analyze runtime_confirmed findings in a campaign for composability.
 * Returns proposed chains with severity scores and exploit ordering.
 */
export async function composeChains(campaignId) {
  const campaign = await prisma.pahCampaign.findUnique({
    where: { id: campaignId },
    select: { id: true, scanId: true },
  });
  if (!campaign) return { error: 'Campaign not found.' };

  // Get all chains in this campaign
  const chains = await prisma.pahChain.findMany({
    where: { campaignId },
    select: { id: true },
  });
  const chainIds = chains.map((c) => c.id);

  // Get all vulnerabilities that are runtime_confirmed or higher
  const whereClause = {
    scanId: campaign.scanId,
    pahState: { in: ['runtime_confirmed', 'production_exploitable', 'reportable', 'payable', 'submission_ready'] },
  };

  // If there are chains, also include findings in those chains regardless of state
  if (chainIds.length > 0) {
    whereClause.OR = [
      { pahChainId: { in: chainIds } },
      { pahState: { in: ['runtime_confirmed', 'production_exploitable', 'reportable', 'payable', 'submission_ready'] } },
    ];
  }

  const vulnerabilities = await prisma.vulnerability.findMany({
    where: whereClause,
    select: {
      id: true,
      pahState: true,
      pahChainId: true,
      jsonAnswer: true,
      pahRuntimeResult: true,
      rank: true,
      pahStateHistory: true,
    },
  });

  if (vulnerabilities.length < 2) {
    return {
      campaignId: campaignId.toString(),
      totalFindings: vulnerabilities.length,
      chains: [],
      message: 'Need at least 2 runtime_confirmed findings to compose chains.',
    };
  }

  // Classify each finding
  const classified = vulnerabilities.map((v) => ({
    ...v,
    id: v.id.toString(),
    categories: classifyFinding(v),
    title: v.jsonAnswer?.title || 'Unnamed finding',
    severity: v.jsonAnswer?.severity || 'low',
  }));

  // Find matching composability patterns
  const proposedChains = [];

  for (const pattern of COMPOSABILITY_PATTERNS) {
    // Find findings that match each required category
    const matches = pattern.required.map((cat) =>
      classified.filter((f) => f.categories.includes(cat))
    );

    // Check if we have at least one finding for each required category
    const missing = matches.findIndex((m) => m.length === 0);
    if (missing !== -1) continue;

    // Build all combinations (simplified: take first finding for each category)
    const chainFindings = pattern.required.map((_, i) => matches[i][0]);

    // Ensure at least 2 unique findings
    const uniqueIds = new Set(chainFindings.map((f) => f.id));
    if (uniqueIds.size < 2) continue;

    // Score the chain
    const score = scoreChain(chainFindings, pattern);
    if (!score) continue;

    // Determine attack order
    const attackOrder = pattern.required.map((cat, i) => ({
      step: i + 1,
      category: cat,
      findingId: chainFindings[i].id,
      title: chainFindings[i].title,
    }));

    proposedChains.push({
      name: pattern.chainLabel,
      description: pattern.description,
      requiredCategories: pattern.required,
      severity: score.combinedSeverity,
      severityScore: score.combinedScore,
      estimatedPayout: score.estimatedPayoutMultiplier,
      attackOrder,
      findings: chainFindings.map((f) => ({
        id: f.id,
        title: f.title,
        severity: f.severity,
        state: f.pahState,
        categories: f.categories,
      })),
      preconditions: generateChainPreconditions(chainFindings, pattern),
      exploitFlow: generateExploitFlow(chainFindings, pattern),
    });
  }

  // Also check for shared-state composability — findings that touch the same contract
  const sharedStateChains = await findSharedStateChains(classified);

  const allChains = [...proposedChains, ...sharedStateChains];

  return {
    campaignId: campaignId.toString(),
    totalFindings: vulnerabilities.length,
    patternsMatched: proposedChains.length,
    sharedStateChains: sharedStateChains.length,
    totalProposedChains: allChains.length,
    chains: allChains.sort((a, b) => {
      const sev = { critical: 4, high: 3, medium: 2, low: 1 };
      return (sev[b.severity] || 0) - (sev[a.severity] || 0);
    }),
  };
}

// ── Shared State Analysis ────────────────────────────────────────────────────

/**
 * Find chains based on findings that share state (touch the same contract
 * or storage variable), even if they don't match predefined patterns.
 */
async function findSharedStateChains(classified) {
  const chains = [];
  const stateMap = new Map(); // contract/state -> finding ids

  for (const finding of classified) {
    const json = finding.jsonAnswer || {};
    const affected = json.affectedContracts || json.affected || [];
    if (Array.isArray(affected)) {
      for (const contract of affected) {
        const key = typeof contract === 'string' ? contract : contract.name || contract.address || '';
        if (key) {
          if (!stateMap.has(key)) stateMap.set(key, []);
          stateMap.get(key).push(finding);
        }
      }
    }
  }

  for (const [contract, findings] of stateMap) {
    if (findings.length >= 2 && !chains.some((c) => c.contract === contract)) {
      // Categories present across findings on this contract
      const allCats = new Set(findings.flatMap((f) => f.categories));
      const uniqueIds = new Set(findings.map((f) => f.id));

      chains.push({
        name: `Shared State: ${contract}`,
        description: `${uniqueIds.size} findings affect the same contract "${contract}". They may compose into a multi-step exploit.`,
        severity: 'high',
        severityScore: 3,
        estimatedPayout: '1.5-2x base bounty',
        contract,
        totalFindings: uniqueIds.size,
        categoriesPresent: [...allCats],
        findings: findings.map((f) => ({
          id: f.id,
          title: f.title,
          severity: f.severity,
          state: f.pahState,
          categories: f.categories,
        })),
        attackOrder: findings.map((f, i) => ({
          step: i + 1,
          findingId: f.id,
          title: f.title,
        })),
        preconditions: [
          'All findings in this chain target the same contract.',
          'Consider whether executing one exploit changes the state required for the next.',
          'Verify independence: the findings should not cancel each other out.',
        ],
        exploitFlow: `The ${contract} contract has ${findings.length} overlapping issues. A combined exploit could execute them in sequence within a single transaction or MEV bundle.`,
      });
    }
  }

  return chains;
}

// ── Precondition Generation ──────────────────────────────────────────────────

function generateChainPreconditions(findings, pattern) {
  const preconditions = [];

  // General chain preconditions
  preconditions.push('All member findings must be independently confirmed at runtime.');
  preconditions.push('Atomic execution: the chain must fit within one transaction or MEV bundle.');
  preconditions.push('State consistency: each step must leave the state in the expected condition for the next.');

  // Pattern-specific preconditions
  if (pattern.pattern === 'flash_loan_price_oracle') {
    preconditions.push('Sufficient liquidity in the flash loan pool to manipulate the oracle.');
    preconditions.push('The oracle uses the manipulated pool as a price source (e.g., TWAP from a low-liquidity pool).');
    preconditions.push('Liquidation is profitable after the price manipulation, net of fees.');
  }

  if (pattern.pattern === 'access_control_bypass') {
    preconditions.push('The bypassed function must be callable by the attacker account.');
    preconditions.push('No secondary guard (e.g., rate limit, pausability) prevents the call.');
  }

  if (pattern.pattern === 'reentrancy_drain') {
    preconditions.push('The external call goes to an attacker-controlled contract.');
    preconditions.push('The contract has sufficient balance to drain.');
  }

  if (pattern.pattern === 'governance_timelock') {
    preconditions.push('The attacker must acquire sufficient voting power or bypass vote requirements.');
    preconditions.push('The timelock bypass must actually execute the malicious proposal.');
  }

  if (pattern.pattern === 'cross_chain_replay') {
    preconditions.push('The same message ID is accepted on both chains.');
    preconditions.push('The replay is profitable across chains after gas costs.');
  }

  return preconditions;
}

// ── Exploit Flow Generation ──────────────────────────────────────────────────

function generateExploitFlow(findings, pattern) {
  const steps = pattern.required.map((cat, i) => {
    const finding = findings[i];
    return `Step ${i + 1}: Exploit "${finding.title}" (${cat}) — ${finding.jsonAnswer?.description || 'Execute the runtime-confirmed PoC for this finding.'}`;
  });

  return [
    ...steps,
    `---`,
    `Severity multiplier: ${pattern.severityMultiplier}x of the average finding severity.`,
    `Estimated impact: ${pattern.severityMultiplier > 2 ? 'Critical' : 'High'} combined.`,
    `Verify that no step invalidates the preconditions of subsequent steps.`,
  ].join('\n');
}

// ── Save Proposed Chain ──────────────────────────────────────────────────────

/**
 * Save a proposed chain to the database for a campaign.
 */
export async function saveProposedChain(campaignId, chainData) {
  const vulnerabilityIds = chainData.findings?.map((f) => BigInt(f.id)) || [];
  const vulnerabilities = await prisma.vulnerability.findMany({
    where: { id: { in: vulnerabilityIds } },
    select: { id: true, pahState: true },
  });

  // Verify all findings are at least runtime_confirmed
  const notConfirmed = vulnerabilities.filter((v) => !['runtime_confirmed', 'production_exploitable', 'reportable', 'payable', 'submission_ready'].includes(v.pahState || ''));
  if (notConfirmed.length > 0) {
    return {
      error: `Findings ${notConfirmed.map((v) => v.id.toString()).join(', ')} are not runtime_confirmed.`,
    };
  }

  const chain = await prisma.pahChain.create({
    data: {
      campaignId,
      name: chainData.name,
      description: chainData.description || null,
      severity: chainData.severity || 'high',
      preconditions: chainData.preconditions || [],
      exploitFlow: chainData.exploitFlow || null,
      state: 'candidate',
    },
  });

  // Link vulnerabilities to this chain
  if (vulnerabilityIds.length > 0) {
    await prisma.vulnerability.updateMany({
      where: { id: { in: vulnerabilityIds } },
      data: { pahChainId: chain.id },
    });
  }

  return {
    id: chain.id.toString(),
    name: chain.name,
    severity: chain.severity,
    vulnerabilityCount: vulnerabilityIds.length,
    state: chain.state,
    createdAt: chain.insertedAt,
  };
}
