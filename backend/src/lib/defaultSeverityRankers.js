import { prisma } from '../db.js';
import { managedResourceMetadata, managedResourceRefresh } from './targetProfiles.js';

export const DEFAULT_SEVERITY_RANKERS = [
  {
    name: 'Blockchain security triage',
    targetProfile: 'web3',
    description: 'A conservative production-impact ranker suitable for a first scan.',
    content: `Rank only findings with a concrete, externally reachable production trigger.

- Critical: consensus or integrity corruption, network-wide persistent outage, or unauthorized asset creation, destruction, or theft.
- High: realistic remote input causing a prolonged service outage, consensus safety/liveness failure, authentication bypass, or substantial asset impact.
- Medium: bounded availability, authorization, or integrity impact with meaningful prerequisites or limited blast radius.
- Low: defense-in-depth issues with a concrete but minor production impact.
- Informational: hardening opportunities without demonstrated security impact.

Prefer end-to-end evidence, reachable default or supplied configuration, and reproducible triggers. Demote theoretical, test-only, privileged-local, brute-force, race-dependent, non-default, and unverified findings. Rank likely false positives last.`,
  },
  {
    name: 'PAH program-aware severity',
    targetProfile: 'web3',
    description:
      'PAH state-machine severity ranker that calibrates severity to the bounty program payout grid. Before production_exploitable, severity is provisional only. After payable, it is program-calibrated.',
    content: `Rank findings using the PAH severity policy and state-machine awareness.

PAH SEVERITY PRINCIPLES:
- Before 'production_exploitable' state: severity is PROVISIONAL ONLY — never assign final severity.
- After 'production_exploitable': assign technical severity based on on-chain impact.
- After 'payable': severity is PROGRAM-CALIBRATED against the bounty program's payout grid.

TECHNICAL SEVERITY (use when pah_state >= runtime_confirmed):
- Critical: direct loss of user funds without meaningful preconditions, consensus corruption, permanent network halt, unauthorized minting/inflation, malicious governance takeover.
- High: loss of funds with realistic preconditions (flash loan, oracle manipulation with bounded cost), temporary network outage, authentication bypass on privileged functions, sandwich attacks with non-negligible MEV.
- Medium: bounded asset loss with significant prerequisites, temporary denial of service, griefing with no direct profit, failed protocol accounting without theft.
- Low: defense-in-depth, hypothetical precondition chains requiring multiple unlikely conditions, theoretical rounding below dust thresholds, admin-only issues with timelock.
- Informational: style concerns, test-only behavior, dead code, documentation gaps, compiler warnings, events/missing events with no security impact.

PROGRAM-CALIBRATED SEVERITY (use when pah_state >= payable):
- Immunefi: Critical >= $50K, High >= $5K, Medium >= $500.
- HackenProof: Critical >= $30K, High >= $5K, Medium >= $1K.
- Cantina: Critical >= $50K, High >= $10K, Medium >= $1K.
- Code4rena: Critical >= $50K, High >= $5K, Medium >= $500.

HARD RULES:
1. No static_signal or candidate finding receives a severity above 'Provisional'.
2. No finding with a required vm.store, vm.etch, or non-production cheatcode can be ranked above Medium.
3. No finding with an unreachable precondition can be ranked above Low.
4. Chain compositions: evaluate the COMPOUND impact, not the individual low-severity components. Low + Low that composes to Critical = Critical.
5. Conservative demotion beats speculative promotion. When uncertain, rank lower and document the uncertainty.`,
  },
  {
    name: 'Web2 application security triage',
    targetProfile: 'web2',
    description: 'Ranks reproducible web and API impact across users, tenants, roles, and business workflows.',
    content: `Rank only concrete, reproducible impact on an in-scope web application or API. Do not infer severity from a vulnerability label alone.\n\n- Critical: unauthenticated or broadly reachable compromise of sensitive data or privileged control across tenants, or severe integrity impact with realistic prerequisites.\n- High: cross-user or cross-tenant access, privilege escalation, authentication bypass, sensitive data exposure, or practical server-side request forgery with material impact.\n- Medium: meaningful but bounded authorization, injection, session, business-flow, or data-integrity impact.\n- Low: limited security impact requiring unusual user interaction, narrow conditions, or substantial privileges.\n- Informational: hardening advice without demonstrated impact.\n\nState the affected role and objects, attacker prerequisites, scope, evidence quality, and uncertainty. Treat rate limits and race conditions as findings only when a bounded, repeatable test demonstrates a real consequence. Never assign severity from a bounty payout chart unless the target program's captured policy is supplied.`,
  },
  {
    name: 'Web2 bug bounty policy mapping',
    targetProfile: 'web2',
    description: 'Maps technical impact to the supplied program policy without inventing payout or eligibility rules.',
    content: `Evaluate the finding against only the supplied program scope and policy snapshot. Separate technical severity from program eligibility.\n\n1. Identify the affected asset and verify it is explicitly in scope.\n2. Check exclusions, known issues, safe-harbor constraints, and proof-of-concept requirements using the supplied snapshot.\n3. Describe the affected users, data, actions, and business flow.\n4. Record policy gaps as unknown; never guess a payout range or claim a report is eligible without source evidence.\n5. Preserve the deterministic replay evidence and list any missing role, request, or impact proof.`,
  },
  {
    name: 'Repository application security triage',
    targetProfile: 'repository',
    description: 'Ranks source-code findings by reachable application impact and runtime evidence.',
    content: `Rank source-code findings by a demonstrated attacker path from an externally reachable entrypoint to a security impact. Consider authentication, authorization, trust boundaries, affected data, and deployment defaults. Do not treat a static pattern as proof of exploitability. State the evidence and prerequisites, and keep severity provisional when runtime or deployment reachability is unknown.`,
  },
];

if (process.env.PAH_ENABLE_EVALUATION_RESOURCES === '1') {
  DEFAULT_SEVERITY_RANKERS.push({
    name: 'PAH program-aware severity v2 evaluation',
    targetProfile: 'web3',
    description:
      'PAH state-machine severity ranker that calibrates severity to the bounty program payout grid. Before production_exploitable, severity is provisional only. After payable, it is program-calibrated.',
    content: `Rank findings using the PAH severity policy and state-machine awareness.

PAH SEVERITY PRINCIPLES:
- Before 'production_exploitable' state: severity is PROVISIONAL ONLY — never assign final severity.
- After 'production_exploitable': assign technical severity based on on-chain impact.
- After 'payable': severity is PROGRAM-CALIBRATED against the bounty program's payout grid.

TECHNICAL SEVERITY (provisional at runtime_confirmed; verified only with trusted production_exploitable evidence):
- Critical: direct loss of user funds without meaningful preconditions, consensus corruption, permanent network halt, unauthorized minting/inflation, malicious governance takeover.
- High: loss of funds with realistic preconditions (flash loan, oracle manipulation with bounded cost), temporary network outage, authentication bypass on privileged functions, sandwich attacks with non-negligible MEV.
- Medium: bounded asset loss with significant prerequisites, temporary denial of service, griefing with no direct profit, failed protocol accounting without theft.
- Low: defense-in-depth, hypothetical precondition chains requiring multiple unlikely conditions, theoretical rounding below dust thresholds, admin-only issues with timelock.
- Informational: style concerns, test-only behavior, dead code, documentation gaps, compiler warnings, events/missing events with no security impact.

PROGRAM-CALIBRATED SEVERITY (use when pah_state >= payable):
Use only the supplied program policy snapshot and record its source and date.
Keep technical severity independent from eligibility and reward estimates.
If the policy is missing, report eligibility and rewards as unknown. Never infer payout from the platform name.
State supporting evidence and unresolved assumptions for every classification.

HARD RULES:
1. Candidate and static_signal severity is provisional; name the estimated impact separately from verification status.
2. No finding with a required vm.store, vm.etch, or non-production cheatcode can be ranked above Medium.
3. No finding with an unreachable precondition can be ranked above Low.
4. Chain compositions: evaluate the COMPOUND impact, not the individual low-severity components. Low + Low that composes to Critical = Critical.
5. Conservative demotion beats speculative promotion. When uncertain, rank lower and document the uncertainty.`,
  });
}

export const DEFAULT_SEVERITY_RANKER_NAMES = DEFAULT_SEVERITY_RANKERS.map((ranker) => ranker.name);

export function isDefaultSeverityRankerName(name) {
  return DEFAULT_SEVERITY_RANKER_NAMES.includes(name);
}

export async function ensureDefaultSeverityRankers(client = prisma) {
  return client.$transaction(async (tx) => {
    await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext('open-kritt-default-severity-rankers'))`;

    const installed = [];
    for (const ranker of DEFAULT_SEVERITY_RANKERS) {
      const existing = await tx.severityRanker.findFirst({
        where: { name: ranker.name },
        orderBy: { insertedAt: 'asc' },
      });
      const parts = [ranker.name, ranker.description, ranker.content, ranker.targetProfile];
      const data = {
        ...ranker,
        ...managedResourceMetadata({
          targetProfile: ranker.targetProfile,
          resourceVersion: 2,
          sourceRevision: 'builtin:severity-rankers:v2',
          parts,
        }),
      };
      if (!existing) {
        await tx.severityRanker.create({ data });
        installed.push(ranker.name);
        continue;
      }
      const refresh = managedResourceRefresh(existing, {
        currentParts: [existing.name, existing.description, existing.content, existing.targetProfile],
        nextParts: parts,
        targetProfile: ranker.targetProfile,
        resourceVersion: 2,
        sourceRevision: 'builtin:severity-rankers:v2',
      });
      if (refresh.action === 'adopt') {
        await tx.severityRanker.update({ where: { id: existing.id }, data: { ...refresh.data, stale: false } });
      }
      if (refresh.action === 'update') {
        await tx.severityRanker.update({
          where: { id: existing.id },
          data: { ...data, resourceVersion: existing.resourceVersion + 1 },
        });
        installed.push(ranker.name);
      } else if (refresh.action === 'stale' && !existing.stale) {
        await tx.severityRanker.update({ where: { id: existing.id }, data: { stale: true } });
      }
    }
    return installed;
  });
}
