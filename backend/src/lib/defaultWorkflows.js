import fs from 'node:fs';
import { prisma } from '../db.js';
import { STEP_RESULTS_TABLE, VULNERABILITIES_TABLE } from './constants.js';
import { managedResourceMetadata, managedResourceRefresh } from './targetProfiles.js';
import { lockWorkflowForEdit } from './workflowLocks.js';

export const DEFAULT_WORKFLOWS = JSON.parse(
  fs.readFileSync(new URL('./defaultWorkflowSeeds.json', import.meta.url), 'utf8')
);

// Explicit installation opt-in keeps the stable resource available for baseline runs.
if (process.env.PAH_ENABLE_EVALUATION_RESOURCES === '1') {
  DEFAULT_WORKFLOWS.push(JSON.parse(fs.readFileSync(new URL('./pahEvaluationWorkflow.json', import.meta.url), 'utf8')));
}

export const DEFAULT_WORKFLOW_NAMES = DEFAULT_WORKFLOWS.map((workflow) => workflow.name);

export function isDefaultWorkflowName(name) {
  return DEFAULT_WORKFLOW_NAMES.includes(name);
}

const DEFAULT_WORKFLOW_SOURCE_REVISION = 'builtin:default-workflow-seeds:v3';

function parseOutputFormat(value) {
  if (value && typeof value === 'object' && !Array.isArray(value)) return value;
  try {
    return JSON.parse(value);
  } catch {
    return {};
  }
}

function seedWorkflowParts(workflow) {
  const maxDepth = Math.max(...workflow.levels.map((level) => level.depth));
  const levels = workflow.levels.map((level) => ({
    depth: level.depth,
    multiOutput: level.multiOutput ?? false,
    consumesAll: level.consumeAll ?? false,
    isLastStep: level.isLastStep ?? level.depth === maxDepth,
    outputTable:
      level.outputTable ||
      ((level.isLastStep ?? level.depth === maxDepth) ? VULNERABILITIES_TABLE : STEP_RESULTS_TABLE),
    outputFormat: level.outputFormat,
    steps: level.steps.map((step) => ({ name: step.name ?? null, content: step.content })),
  }));
  return [workflow.name, workflow.description, workflow.targetProfile || 'all', levels];
}

function storedWorkflowParts(workflow, steps) {
  const byDepth = new Map();
  for (const step of steps) {
    const level = byDepth.get(step.depth) || {
      depth: step.depth,
      multiOutput: step.multiOutput ?? false,
      consumesAll: step.consumesAll ?? false,
      isLastStep: step.isLastStep ?? false,
      outputTable: step.outputTable,
      outputFormat: parseOutputFormat(step.outputFormat),
      steps: [],
    };
    level.steps.push({ name: step.name ?? null, content: step.content });
    byDepth.set(step.depth, level);
  }
  return [
    workflow.name,
    workflow.description,
    workflow.targetProfile || 'all',
    [...byDepth.values()].sort((a, b) => a.depth - b.depth),
  ];
}

export async function ensureDefaultWorkflows(client = prisma) {
  return client.$transaction(async (tx) => {
    await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext('open-kritt-default-workflows'))`;

    const installed = [];
    for (const workflow of DEFAULT_WORKFLOWS) {
      let replacementVersion = 2;
      let existing = await tx.workflow.findFirst({
        where: { name: workflow.name },
        orderBy: { id: 'desc' },
        select: {
          id: true,
          stepIds: true,
          name: true,
          description: true,
          targetProfile: true,
          managedBy: true,
          resourceVersion: true,
          sourceRevision: true,
          contentHash: true,
          stale: true,
        },
      });
      if (existing) {
        await lockWorkflowForEdit(tx, existing.id);
        existing = await tx.workflow.findUnique({
          where: { id: existing.id },
          select: {
            id: true,
            stepIds: true,
            name: true,
            description: true,
            targetProfile: true,
            managedBy: true,
            resourceVersion: true,
            sourceRevision: true,
            contentHash: true,
            stale: true,
          },
        });
      }
      let existingSteps = [];
      if (existing?.stepIds?.length) {
        const stepCount = await tx.step.count({ where: { id: { in: existing.stepIds } } });
        if (stepCount === existing.stepIds.length)
          existingSteps = await tx.step.findMany({
            where: { id: { in: existing.stepIds } },
            orderBy: [{ depth: 'asc' }, { id: 'asc' }],
          });
      }

      const targetProfile = workflow.targetProfile || 'all';
      const nextParts = seedWorkflowParts(workflow);
      const sourceRevision =
        workflow.name === 'pah-full-audit'
          ? 'builtin:pah-full-audit;pashov/skills@0e3ab723'
          : DEFAULT_WORKFLOW_SOURCE_REVISION;
      const nextMetadata = managedResourceMetadata({
        targetProfile,
        resourceVersion: 2,
        sourceRevision,
        parts: nextParts,
      });
      if (existing) {
        if (!existing.stepIds?.length || existingSteps.length !== existing.stepIds.length) {
          if (existing.managedBy !== 'open-kritt') continue;
          if (!existing.stale) await tx.workflow.update({ where: { id: existing.id }, data: { stale: true } });
          replacementVersion = Number(existing.resourceVersion || 1) + 1;
          existing = null;
        } else {
          const currentParts = storedWorkflowParts(existing, existingSteps);
          const refresh = managedResourceRefresh(existing, {
            currentParts,
            nextParts,
            targetProfile,
            resourceVersion: 3,
            sourceRevision,
          });
          if (refresh.action === 'unchanged') continue;
          if (refresh.action === 'preserve') continue;
          if (refresh.action === 'adopt') {
            await tx.workflow.update({ where: { id: existing.id }, data: { ...refresh.data, stale: false } });
            continue;
          }
          if (refresh.action === 'stale') {
            if (!existing.stale) await tx.workflow.update({ where: { id: existing.id }, data: { stale: true } });
            // Preserve edited historical content while restoring a clean default.
            replacementVersion = Number(existing.resourceVersion || 1) + 1;
            existing = null;
          }
        }
        if (existing) {
          const scanCount = await tx.scan.count({ where: { workflowId: existing.id } });
          if (scanCount > 0) {
            if (!existing.stale) await tx.workflow.update({ where: { id: existing.id }, data: { stale: true } });
            // A scan keeps its original workflow and steps. Install a new version
            // for new scans instead of hiding the only selectable default.
            replacementVersion = Number(existing.resourceVersion || 1) + 1;
            existing = null;
          }
        }
      }

      const stepIds = [];
      for (const level of workflow.levels) {
        const maxDepth = Math.max(...workflow.levels.map((l) => l.depth));
        const isLastStep = level.isLastStep ?? level.depth === maxDepth;
        for (const step of level.steps) {
          const created = await tx.step.create({
            data: {
              content: step.content,
              outputFormat: JSON.stringify(level.outputFormat),
              name: step.name,
              depth: level.depth,
              multiOutput: level.multiOutput,
              consumesAll: level.consumeAll ?? false,
              isLastStep,
              outputTable: level.outputTable || (isLastStep ? VULNERABILITIES_TABLE : STEP_RESULTS_TABLE),
            },
          });
          stepIds.push(created.id);
        }
      }

      const data = {
        name: workflow.name,
        description: workflow.description,
        stepIds,
        extra: workflow.extra || [],
        ...(existing
          ? { resourceVersion: existing.resourceVersion + 1 }
          : { ...nextMetadata, resourceVersion: replacementVersion }),
        ...(existing
          ? {
              targetProfile,
              managedBy: 'open-kritt',
              sourceRevision,
              contentHash: nextMetadata.contentHash,
              stale: false,
            }
          : {}),
      };
      const saved = existing
        ? await tx.workflow.update({ where: { id: existing.id }, data })
        : await tx.workflow.create({ data });
      installed.push(saved.name);
      if (existing?.stepIds?.length) await tx.step.deleteMany({ where: { id: { in: existing.stepIds } } });
    }

    return installed;
  });
}
