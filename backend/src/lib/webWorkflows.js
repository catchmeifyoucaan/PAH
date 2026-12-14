// Target-aware workflow selection and generation for live web targets.
//
// A live scan should not require the operator to hand-pick a repository workflow.
// When creation asks for an automatic workflow we reuse a shared Web2 resource.
// The engine runs live targets as a campaign; these stages describe its contract
// and are not scheduled as generic repository jobs.
import { VULNERABILITIES_TABLE, STEP_RESULTS_TABLE } from './constants.js';
import { managedResourceMetadata } from './targetProfiles.js';

export const WEB_WORKFLOW_NAME = 'Web target — autonomous v4';
export function webWorkflowName(_target = {}) {
  return WEB_WORKFLOW_NAME;
}

export function webWorkflowDraft(_target = {}) {
  return {
    name: WEB_WORKFLOW_NAME,
    description: 'Live Web2 campaign: scope and identity preflight, bounded surface discovery, evidence-led hypothesis testing, verification, and coverage reporting. The campaign engine runs these phases directly.',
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
              'Read target kind, supplied hosts, and start URLs from TARGET.json and SCOPE.json.',
              'Start with reachability and service fingerprinting. Read TARGET.json, WORKSPACE.json, SCOPE.json, browser observations, response headers, scripts, and recon evidence before sending tests.',
              'Identify login, MFA/OTP, SSO redirects, session state, and available roles. Use only operator-supplied identities; never guess credentials or bypass a human challenge.',
              'Render the application when available and inventory same-scope browser routes, API requests, forms, parameters, GraphQL operations, and OpenAPI documents. Sample route families within the configured recon page budget. Record methods, auth state, evidence source, and role.',
              'Only hosts marked attackable in SCOPE.json may be tested. A visit-only authentication redirect is never an attack target.',
              'Summarize confirmed technologies, auth coverage, routes, high-value objects/workflows, scope decisions, and explicit inventory gaps. A technology guess is not a finding.',
            ].join('\n'),
          },
        ],
      },
      {
        depth: 1,
        multiOutput: false,
        consumesAll: false,
        outputFormat: {
          hypotheses: 'array',
          hypothesis_evidence_refs: 'array',
          blockers: 'array',
        },
        steps: [
          {
            name: 'Prioritize evidence-led hypotheses',
            content: [
              'Group discovered routes by method, route template, parameters, and identity. Prioritize observed authorization boundaries, controlled objects, state transitions, and server-side input behavior.',
              'For each hypothesis record a falsifiable claim, supporting response or browser evidence, required identity, safe validation action, and possible counter-evidence. Preserve untested hypotheses and blockers.',
            ].join('\n'),
          },
        ],
      },
      {
        depth: 2,
        multiOutput: false,
        consumesAll: false,
        outputFormat: { outcomes: 'array', validation_evidence_refs: 'array', unfinished: 'array' },
        steps: [
          {
            name: 'Validate and follow up',
            content: [
              'Test the highest-value hypotheses using scoped requests and supplied identities. Compare controlled objects and role outcomes where available. Use negative controls and preserve contradictory observations.',
              'Follow only directly observed leads. Stop at the request, time, health, scope, or input budget and record unfinished work for the next campaign turn.',
              'Use the enforcing scope proxy for every request. Do not perform destructive actions, access real users’ data, probe private networks, or submit state-changing requests unless the scan policy explicitly permits them.',
            ].join('\n'),
          },
        ],
      },
      {
        depth: 3,
        multiOutput: true,
        consumesAll: false,
        outputFormat: {
          explanation: 'string', file_path: 'string', line: 'number', malicious_input_example: 'string',
          summary: 'string', trigger_flow: 'array', vulnerability_type: 'string', malicious_actor: 'string',
          title: 'string', severity: 'string', description: 'string', location: 'string', evidence: 'string', remediation: 'string',
        },
        steps: [
          {
            name: 'Verify and report findings',
            content: [
              'Report reproducible issues with trusted validation artifacts. Distinguish deterministic validator evidence from model reasoning; include sanitized request/response metadata, role, prerequisites, impact, and a replay procedure with secrets replaced by placeholders.',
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
  return /^web target — .+ — autonomous(?: v\d+)?$/.test(value) || /^web target — autonomous(?: v\d+)?$/.test(value);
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
          resourceVersion: 4,
          sourceRevision: 'builtin:web-target-workflow:v4',
          parts: [draft.name, draft.description, draft.levels],
        }),
      },
    });
  });
}
