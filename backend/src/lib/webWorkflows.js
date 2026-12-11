// Target-aware workflow selection and generation for live web targets.
//
// A live scan should not require the operator to hand-pick a repository workflow.
// When creation asks for an automatic workflow we reuse the web workflow if it
// exists, otherwise we write one whose prompts are specific to the target kind
// and its entries. Steps deliberately read TARGET.json / SCOPE.json instead of
// embedding the target, so a copied workflow stays valid.
import { VULNERABILITIES_TABLE, STEP_RESULTS_TABLE } from './constants.js';
import { managedResourceMetadata } from './targetProfiles.js';

// Fallback name for targets that have no host yet. Real targets get their own
// workflow name so a rollout for one host never reuses another host's prompts.
export const WEB_WORKFLOW_NAME = 'Web target — autonomous v3';

const KIND_LABELS = {
  web_app: 'web application',
  domain: 'domain',
  domain_list: 'domain list',
};

function targetHosts(target = {}) {
  const entries = Array.isArray(target.entries) ? target.entries : [];
  const urls = Array.isArray(target.startUrls) ? target.startUrls : [];
  const hosts = [];
  for (const entry of entries) {
    const host = String(entry || '').trim().toLowerCase();
    if (host && !hosts.includes(host)) hosts.push(host);
  }
  for (const raw of urls) {
    const value = String(raw || '').trim();
    if (!value) continue;
    try {
      const host = new URL(value.includes('://') ? value : `https://${value}`).hostname.toLowerCase();
      if (host && !hosts.includes(host)) hosts.push(host);
    } catch {
      /* ignore unparseable start URLs */
    }
  }
  return hosts;
}

// One workflow per target host, named after its primary host. The same target
// reuses its workflow on later scans; a different host never inherits it.
export function webWorkflowName(target = {}) {
  const hosts = targetHosts(target);
  if (!hosts.length) return WEB_WORKFLOW_NAME;
  const label = hosts[0].slice(0, 80);
  const extra = hosts.length > 1 ? ` +${hosts.length - 1}` : '';
  return `Web target — ${label}${extra} — autonomous v3`;
}

export function webWorkflowDraft(target = {}) {
  const hosts = targetHosts(target);
  const kind = KIND_LABELS[target.kind] || 'live target';
  const scopeLine = hosts.length
    ? `Known hosts: ${hosts.slice(0, 12).join(', ')}${hosts.length > 12 ? ` and ${hosts.length - 12} more` : ''}.`
    : 'Hosts are listed in SCOPE.json.';
  return {
    name: webWorkflowName(target),
    description: `Autonomous ${kind} assessment for ${hosts[0] || 'the live target'}: preflight, browser/API inventory, adaptive scoped testing, deterministic evidence.`,
    extraKeys: [],
    levels: [
      {
        depth: 0,
        multiOutput: false,
        consumesAll: false,
        outputFormat: {
          surface_summary: 'string',
          priority_endpoints: 'string',
          scope_notes: 'string',
        },
        steps: [
          {
            name: 'Map the live surface',
            content: [
              `You are assessing a ${kind}. ${scopeLine}`,
              'Start with reachability and service fingerprinting. Read TARGET.json, WORKSPACE.json, SCOPE.json, browser observations, response headers, scripts, and recon evidence before sending tests.',
              'Identify login, MFA/OTP, SSO redirects, session state, and available roles. Use only operator-supplied identities; never guess credentials or bypass a human challenge.',
              'Render the application when available and inventory same-scope browser routes, API requests, forms, parameters, GraphQL operations, and OpenAPI documents. Record methods, auth state, evidence source, and role.',
              'Only hosts marked attackable in SCOPE.json may be tested. A visit-only authentication redirect is never an attack target.',
              'Summarize confirmed technologies, auth coverage, routes, high-value objects/workflows, scope decisions, and explicit inventory gaps. A technology guess is not a finding.',
            ].join('\n'),
          },
        ],
      },
      {
        depth: 1,
        multiOutput: true,
        consumesAll: false,
        outputFormat: {
          title: 'string',
          severity: 'string',
          description: 'string',
          location: 'string',
          evidence: 'string',
          remediation: 'string',
        },
        steps: [
          {
            name: 'Attack priority endpoints',
            content: [
              'Work the highest-risk reachable endpoints from the mapped surface. Compare supplied roles and controlled objects where available; prioritize object/function/property authorization, authentication/session boundaries, business-state transitions, and server-side input handling.',
              'Follow new verified routes and leads by returning them to the campaign queue; continue until the scoped queue is exhausted or the recorded budget/health/input stop condition is reached.',
              'Use the enforcing scope proxy for every request. Do not perform destructive actions, access real users’ data, probe private networks, or submit state-changing requests unless the scan policy explicitly permits them.',
              'Report only reproducible issues. Distinguish deterministic validator evidence from model reasoning; include sanitized request/response metadata, role, prerequisites, impact, and a replay procedure with secrets replaced by placeholders.',
              'Never claim full coverage if login, browser rendering, mapping, or replay failed or was skipped. If nothing is provable, return an empty result and preserve the coverage gaps.',
            ].join('\n'),
          },
        ],
      },
    ],
  };
}

export function isWebWorkflowName(name) {
  const value = String(name || '').trim().toLowerCase();
  if (value === WEB_WORKFLOW_NAME.toLowerCase()) return true;
  return /^web target — .+ — autonomous(?: v\d+)?$/.test(value);
}

export async function ensureWebWorkflow(prisma, target = {}) {
  const name = webWorkflowName(target);
  const existing = await prisma.workflow.findFirst({ where: { name } });
  if (existing) return existing;
  const draft = webWorkflowDraft(target);
  return prisma.$transaction(async (tx) => {
    const stepIds = [];
    for (const level of draft.levels) {
      const isLast = level.depth === draft.levels.length - 1;
      for (const step of level.steps) {
        const created = await tx.step.create({
          data: {
            content: step.content,
            outputFormat: JSON.stringify(level.outputFormat),
            name: step.name,
            depth: level.depth,
            multiOutput: level.multiOutput,
            consumesAll: level.consumesAll,
            isLastStep: isLast,
            outputTable: isLast ? VULNERABILITIES_TABLE : STEP_RESULTS_TABLE,
          },
        });
        stepIds.push(created.id);
      }
    }
    return tx.workflow.create({
      data: {
        name: draft.name,
        description: draft.description,
        stepIds,
        extra: draft.extraKeys,
        ...managedResourceMetadata({
          targetProfile: 'web2',
          resourceVersion: 3,
          sourceRevision: 'builtin:web-target-workflow:v3',
          parts: [draft.name, draft.description, draft.levels],
        }),
      },
    });
  });
}
