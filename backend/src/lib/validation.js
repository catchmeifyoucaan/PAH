// Server-side validation of the workflow and post-script rules described in the spec.
// Each validator returns { valid, errors: [{ field, message }], normalized } so the
// API can return precise 422 responses the UI can surface.

import {
  BUILTIN_KEYS,
  REQUIRED_VULN_KEYS,
  REQUIRED_KEY_TYPES,
  RESERVED_POST_SCRIPT_KEYS,
  POST_SCRIPT_MARKDOWN_OUTPUT_KEYS,
  POST_SCRIPT_CHIP_PREFIX,
  FIELD_TYPES,
  EXTRA_KEY,
  THINKING_EFFORTS,
  DEFAULT_THINKING_EFFORT,
  MODEL_PROVIDERS,
  DEFAULT_MODEL_PROVIDER,
  HARNESSES,
  HARNESS_ALIASES,
  MODEL_PROVIDER_HARNESSES,
  HARNESS_THINKING_EFFORTS,
  isModelProviderHarnessCompatible,
  GENERATION_KINDS,
  GENERATION_REQUEST_MAX_LENGTH,
  MODEL_ID_MAX_LENGTH,
  REPO_KINDS,
  LOCAL_SNAPSHOT_REVISION,
  TARGET_KINDS,
  WEB_REPO_KIND,
  LIVE_TARGET_REVISION,
  normalizeDomain,
  normalizeDomainList,
  normalizeWebTargetUrl,
  isValidGithubRepoInput,
  normalizeGithubRepo,
  isValidKey,
  isExtraRef,
  hasMalformedTemplateRefs,
  parseRefs,
  normalizeOutputFormat,
  refResolves,
  extractExtraKeys,
  multiOutputDepthKey,
  isMultiOutputDepthKey,
} from './constants.js';
import { normalizeScopeHost, normalizeScopePolicy, scopeHostState } from './webScope.js';
import { parseWebContextFiles } from './webContext.js';
import {
  LIVE_WEB_TARGET_KINDS,
  REPOSITORY_HUNT_PROFILES,
  TARGET_PROFILES,
  targetProfileForScan,
} from './targetProfiles.js';

class ValidationError extends Error {
  constructor(errors) {
    super('Validation failed');
    this.name = 'ValidationError';
    this.status = 422;
    this.errors = errors;
  }
}
export { ValidationError };

function modelSelectionValidation(body) {
  const errors = [];
  const push = (field, message) => errors.push({ field, message });

  const modelValue = body?.model;
  const model = typeof modelValue === 'string' ? modelValue.trim() : '';
  if (!model) {
    push(
      'model',
      modelValue == null || typeof modelValue === 'string' ? 'A model is required.' : 'Model must be a string.'
    );
  } else if (model.length > MODEL_ID_MAX_LENGTH) {
    push('model', `Model must be ${MODEL_ID_MAX_LENGTH} characters or fewer.`);
  }

  const providerValue = body?.model_provider ?? body?.modelProvider;
  if (providerValue != null && typeof providerValue !== 'string') {
    push('model_provider', 'Model provider must be a string.');
  }
  const rawProvider = typeof providerValue === 'string' ? providerValue.trim().toLowerCase() : DEFAULT_MODEL_PROVIDER;
  const modelProvider = rawProvider || DEFAULT_MODEL_PROVIDER;
  if (!MODEL_PROVIDERS.includes(modelProvider)) {
    push('model_provider', `Model provider must be one of: ${MODEL_PROVIDERS.join(', ')}.`);
  }

  const harnessValue = body?.harness;
  const rawHarness = typeof harnessValue === 'string' ? harnessValue.trim() : '';
  const harness = HARNESS_ALIASES[rawHarness] || rawHarness;
  if (!harness) {
    push(
      'harness',
      harnessValue == null || typeof harnessValue === 'string' ? 'A harness is required.' : 'Harness must be a string.'
    );
  } else if (!HARNESSES.includes(harness)) push('harness', `Harness must be one of: ${HARNESSES.join(', ')}.`);
  else if (MODEL_PROVIDERS.includes(modelProvider) && !isModelProviderHarnessCompatible(modelProvider, harness)) {
    push(
      'harness',
      `Harness "${harness}" is not compatible with model provider "${modelProvider}". Use ${MODEL_PROVIDER_HARNESSES[
        modelProvider
      ].join(' or ')}.`
    );
  }

  const effortValue = body?.thinking_effort ?? body?.thinkingEffort;
  if (effortValue != null && typeof effortValue !== 'string') {
    push('thinking_effort', 'Thinking effort must be a string.');
  }
  const rawEffort = typeof effortValue === 'string' ? effortValue.trim() : DEFAULT_THINKING_EFFORT;
  const thinkingEffort = rawEffort || DEFAULT_THINKING_EFFORT;
  if (!THINKING_EFFORTS.includes(thinkingEffort)) {
    push('thinking_effort', `Thinking effort must be one of: ${THINKING_EFFORTS.join(', ')}.`);
  } else if (HARNESSES.includes(harness) && !HARNESS_THINKING_EFFORTS[harness]?.includes(thinkingEffort)) {
    push('thinking_effort', `Thinking effort "${thinkingEffort}" is not supported by harness "${harness}".`);
  }

  return { errors, normalized: { model, modelProvider, harness, thinkingEffort } };
}

export function validateModelSelection(body) {
  const { errors, normalized } = modelSelectionValidation(body);
  if (errors.length) throw new ValidationError(errors);
  return normalized;
}

// ----------------------------------------------------------------------------
// Workflow validation
//
// Expected input shape (from the workflow builder):
// {
//   name: string,
//   description?: string,
//   levels: [
//     { depth: int, multiOutput: bool,
//       outputFormat: { key: type } | [{ key, type }],
//       steps: [ { name?: string, content: string } ] }
//   ]
// }
// ----------------------------------------------------------------------------
export function validateWorkflow(body) {
  const errors = [];
  const push = (field, message) => errors.push({ field, message });

  const name = typeof body?.name === 'string' ? body.name.trim() : '';
  if (!name) push('name', 'Workflow name is required.');
  const targetProfile = normalizeResourceTargetProfile(
    body?.targetProfile ?? body?.target_profile,
    'targetProfile',
    push
  );

  const levels = Array.isArray(body?.levels) ? body.levels : null;
  if (!levels || levels.length === 0) {
    push('levels', 'At least one step (depth 0) is required.');
    throw new ValidationError(errors);
  }

  // Normalize each level's output format up front (so we can detect bad JSON).
  const normLevels = levels.map((lvl, i) => {
    let outputFormat = {};
    try {
      outputFormat = normalizeOutputFormat(lvl?.outputFormat ?? {});
    } catch {
      push(`levels[${i}].outputFormat`, 'Output format is not valid JSON.');
    }
    return {
      depth: Number(lvl?.depth),
      multiOutput: Boolean(lvl?.multiOutput),
      consumesAll: Boolean(lvl?.consumesAll ?? lvl?.consume_all_previous),
      outputFormat,
      steps: Array.isArray(lvl?.steps) ? lvl.steps : [],
    };
  });

  const levelAt = (d) => normLevels.find((l) => l.depth === d);
  // Any non-root depth may batch: even a single-step depth runs once per upstream
  // output, so the depth below it sees multiple results. We trust the opt-in and
  // only require that there be a previous depth to collapse (depth > 0).
  const effectiveConsumes = (level) => !!level.consumesAll && level.depth > 0;

  // Keys available to a step at `depth`: built-ins + earlier depths' outputs,
  // except that each batching boundary clears all branch-specific ancestor keys.
  // Already-collapsed arrays remain unambiguous and survive later boundaries.
  const availableAt = (depth) => {
    let available = new Set(BUILTIN_KEYS);
    const earlier = normLevels.filter((level) => level.depth < depth).sort((a, b) => a.depth - b.depth);
    for (const e of earlier) {
      if (e.depth >= depth) continue;
      const consumer = levelAt(e.depth + 1);
      if (consumer && effectiveConsumes(consumer)) {
        const collapsed = new Set(BUILTIN_KEYS);
        for (const key of available) {
          if (isMultiOutputDepthKey(key)) collapsed.add(key);
        }
        collapsed.add(multiOutputDepthKey(e.depth));
        available = collapsed;
      } else {
        Object.keys(e.outputFormat).forEach((key) => available.add(key));
      }
    }
    return available;
  };

  // --- depth structure ---
  const depths = normLevels.map((l) => l.depth);
  if (depths.some((d) => !Number.isInteger(d) || d < 0)) {
    push('levels', 'Every level needs a non-negative integer depth.');
  }
  const depthSet = new Set(depths);
  if (depthSet.size !== depths.length) push('levels', 'Each depth may only be defined once.');
  if (!depthSet.has(0)) push('levels', 'A step with depth 0 is required.');
  const maxDepth = Math.max(...depths);
  for (let d = 0; d <= maxDepth; d++) {
    if (!depthSet.has(d)) push('levels', `Depth ${d} is missing — depths must be contiguous from 0.`);
  }
  // Depth 0 may have sibling steps too; like any level they share its output
  // format and multi_output flag (enforced structurally by the level model).

  // --- per-level output format + global key uniqueness ---
  const keyCount = {};
  for (const lvl of normLevels) {
    for (const k of Object.keys(lvl.outputFormat)) keyCount[k] = (keyCount[k] || 0) + 1;
  }
  for (const lvl of normLevels) {
    const keys = Object.keys(lvl.outputFormat);
    if (keys.length === 0)
      push(`levels[depth=${lvl.depth}].outputFormat`, 'Output format must define at least one key.');
    for (const [k, type] of Object.entries(lvl.outputFormat)) {
      if (!isValidKey(k)) push(`levels[depth=${lvl.depth}].outputFormat`, `"${k}" is not a valid key name.`);
      if (BUILTIN_KEYS.includes(k) || k === EXTRA_KEY || isMultiOutputDepthKey(k))
        push(`levels[depth=${lvl.depth}].outputFormat`, `"${k}" is a reserved key.`);
      if (keyCount[k] > 1)
        push(`levels[depth=${lvl.depth}].outputFormat`, `"${k}" is used more than once across the workflow.`);
      if (!FIELD_TYPES.includes(type))
        push(`levels[depth=${lvl.depth}].outputFormat`, `"${k}" has an unsupported type "${type}".`);
    }
  }

  // --- steps: content required + reference resolution ---
  // A step may reference built-in keys or keys produced by a STRICTLY earlier depth.
  for (const lvl of normLevels) {
    if (lvl.steps.length === 0) {
      push(`levels[depth=${lvl.depth}].steps`, 'Each depth must contain at least one step.');
    }
    const available = availableAt(lvl.depth);
    lvl.steps.forEach((s, si) => {
      const content = typeof s?.content === 'string' ? s.content : '';
      if (!content.trim()) push(`levels[depth=${lvl.depth}].steps[${si}].content`, 'Prompt content is required.');
      if (hasMalformedTemplateRefs(content)) {
        push(
          `levels[depth=${lvl.depth}].steps[${si}].content`,
          'Contains malformed template syntax. Use references such as {{key}} or {{extra.key}}.'
        );
      }
      const refs = [...new Set(parseRefs(content))];
      // `extra` / `extra.<key>` always resolves (dynamic built-in context).
      const bad = refs.filter((k) => !refResolves(k, available, true));
      if (bad.length) {
        push(
          `levels[depth=${lvl.depth}].steps[${si}].content`,
          `References undefined key(s): ${bad.join(', ')}. Only built-in keys, {{extra.<key>}}, or keys from earlier depths are allowed.`
        );
      }
    });
  }

  // --- terminal step must emit all required vulnerability keys ---
  const terminal = normLevels.find((l) => l.depth === maxDepth);
  if (terminal) {
    const have = new Set(Object.keys(terminal.outputFormat));
    const missing = REQUIRED_VULN_KEYS.filter((k) => !have.has(k));
    if (missing.length) {
      push(
        'terminal.outputFormat',
        `Terminal step (depth ${maxDepth}) is missing required key(s): ${missing.join(', ')}.`
      );
    }
    for (const key of REQUIRED_VULN_KEYS) {
      if (!have.has(key)) continue;
      const expected = REQUIRED_KEY_TYPES[key];
      const actual = terminal.outputFormat[key];
      if (actual !== expected) {
        push('terminal.outputFormat', `Terminal key "${key}" must use type "${expected}", not "${actual}".`);
      }
    }
    if (have.has('exploitable') && terminal.outputFormat.exploitable !== REQUIRED_KEY_TYPES.exploitable) {
      push(
        'terminal.outputFormat',
        `Terminal key "exploitable" must use type "${REQUIRED_KEY_TYPES.exploitable}", not "${terminal.outputFormat.exploitable}".`
      );
    }
  }

  if (errors.length) throw new ValidationError(errors);

  // Collect the distinct {{extra.<key>}} sub-keys referenced anywhere in the workflow.
  const extraKeys = [
    ...new Set(
      normLevels.flatMap((lvl) =>
        lvl.steps.flatMap((s) => extractExtraKeys(typeof s?.content === 'string' ? s.content : ''))
      )
    ),
  ];

  return {
    name,
    description: typeof body.description === 'string' ? body.description : null,
    targetProfile,
    maxDepth,
    // Persist the EFFECTIVE batching flag (only true when the previous depth is multi).
    levels: normLevels
      .slice()
      .sort((a, b) => a.depth - b.depth)
      .map((l) => ({ ...l, consumesAll: effectiveConsumes(l) })),
    extraKeys,
  };
}

// ----------------------------------------------------------------------------
// Post-script validation
//
// Expected input:
// { name: string, content: string,
//   outputFormat: { key: type } | [{ key, type }], description?: string }
// ----------------------------------------------------------------------------
export function validatePostScript(body) {
  const errors = [];
  const push = (field, message) => errors.push({ field, message });

  const name = typeof body?.name === 'string' ? body.name.trim() : '';
  if (!name) push('name', 'Post-script name is required.');
  const targetProfile = normalizeResourceTargetProfile(
    body?.targetProfile ?? body?.target_profile,
    'targetProfile',
    push
  );

  const content = typeof body?.content === 'string' ? body.content : '';
  if (!content.trim()) push('content', 'Content is required.');

  let outputFormat = {};
  try {
    outputFormat = normalizeOutputFormat(body?.outputFormat ?? {});
  } catch {
    push('outputFormat', 'Output format is not valid JSON.');
  }

  const keys = Object.keys(outputFormat);
  if (keys.length === 0) push('outputFormat', 'Output format must define at least one key.');
  const seen = new Set();
  for (const [k, type] of Object.entries(outputFormat)) {
    if (!isValidKey(k)) push('outputFormat', `"${k}" is not a valid key name.`);
    if (RESERVED_POST_SCRIPT_KEYS.includes(k))
      push('outputFormat', `"${k}" is a reserved key and can't be an output key.`);
    if (seen.has(k)) push('outputFormat', `"${k}" is a duplicate output key.`);
    seen.add(k);
    if (!FIELD_TYPES.includes(type)) push('outputFormat', `"${k}" has an unsupported type "${type}".`);
    if (POST_SCRIPT_MARKDOWN_OUTPUT_KEYS.includes(k) && type !== 'string') {
      push('outputFormat', `"${k}" must use type "string" so it can be rendered as Markdown.`);
    }
    if (k === POST_SCRIPT_CHIP_PREFIX) {
      push('outputFormat', `"${POST_SCRIPT_CHIP_PREFIX}" must include a label after the prefix.`);
    }
  }

  // References may only point at reserved context/finding keys.
  const allowed = new Set(RESERVED_POST_SCRIPT_KEYS);
  if (hasMalformedTemplateRefs(content)) {
    push('content', 'Contains malformed template syntax. Use references such as {{key}} or {{extra.key}}.');
  }
  const refs = [...new Set(parseRefs(content))];
  const bad = refs.filter((k) => !allowed.has(k) && !isExtraRef(k));
  if (bad.length)
    push(
      'content',
      `References non-reserved key(s): ${bad.join(', ')}. Only reserved context/finding keys are allowed.`
    );

  if (errors.length) throw new ValidationError(errors);

  return {
    name,
    content,
    description: typeof body.description === 'string' ? body.description : null,
    outputFormat,
    targetProfile,
  };
}

function isObjectMap(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function validateGeneratedText(value, field, label, push) {
  if (typeof value !== 'string') push(field, `${label} must be a string.`);
  else if (!value.trim()) push(field, `${label} is required.`);
}

function validateGeneratedOutputFormat(value, field, push) {
  if (!isObjectMap(value)) {
    push(field, 'Output format must be an object map from field names to field types.');
    return;
  }

  for (const [key, type] of Object.entries(value)) {
    if (typeof type !== 'string' || !FIELD_TYPES.includes(type)) {
      push(`${field}.${key}`, `Output field types must be one of: ${FIELD_TYPES.join(', ')}.`);
    }
  }
}

// Generated artifacts cross a trust boundary from an AI harness. Require the
// exact documented JSON shape before applying the regular semantic rules.
export function validateGeneratedWorkflow(body) {
  const errors = [];
  const push = (field, message) => errors.push({ field, message });

  if (!isObjectMap(body)) throw new ValidationError([{ field: 'result', message: 'Workflow must be an object.' }]);

  validateGeneratedText(body.name, 'name', 'Workflow name', push);
  validateGeneratedText(body.description, 'description', 'Workflow description', push);

  if (!Array.isArray(body.levels) || body.levels.length === 0) {
    push('levels', 'Workflow levels must be a non-empty array.');
  } else {
    body.levels.forEach((level, levelIndex) => {
      const levelField = `levels[${levelIndex}]`;
      if (!isObjectMap(level)) {
        push(levelField, 'Each workflow level must be an object.');
        return;
      }

      if (!Number.isInteger(level.depth) || level.depth < 0) {
        push(`${levelField}.depth`, 'Depth must be a non-negative integer.');
      }
      if (typeof level.multiOutput !== 'boolean') {
        push(`${levelField}.multiOutput`, 'multiOutput must be a boolean.');
      }
      if (typeof level.consumesAll !== 'boolean') {
        push(`${levelField}.consumesAll`, 'consumesAll must be a boolean.');
      }
      validateGeneratedOutputFormat(level.outputFormat, `${levelField}.outputFormat`, push);

      if (!Array.isArray(level.steps) || level.steps.length === 0) {
        push(`${levelField}.steps`, 'Steps must be a non-empty array.');
        return;
      }
      level.steps.forEach((step, stepIndex) => {
        const stepField = `${levelField}.steps[${stepIndex}]`;
        if (!isObjectMap(step)) {
          push(stepField, 'Each workflow step must be an object.');
          return;
        }
        validateGeneratedText(step.name, `${stepField}.name`, 'Step name', push);
        validateGeneratedText(step.content, `${stepField}.content`, 'Step content', push);
      });
    });
  }

  if (errors.length) throw new ValidationError(errors);
  return validateWorkflow(body);
}

export function validateGeneratedPostScript(body) {
  const errors = [];
  const push = (field, message) => errors.push({ field, message });

  if (!isObjectMap(body)) {
    throw new ValidationError([{ field: 'result', message: 'Post-script must be an object.' }]);
  }

  validateGeneratedText(body.name, 'name', 'Post-script name', push);
  validateGeneratedText(body.description, 'description', 'Post-script description', push);
  validateGeneratedText(body.content, 'content', 'Post-script content', push);
  validateGeneratedOutputFormat(body.outputFormat, 'outputFormat', push);

  if (errors.length) throw new ValidationError(errors);
  return validatePostScript(body);
}

// ----------------------------------------------------------------------------
// Natural-language workflow / post-script generation request validation
// ----------------------------------------------------------------------------
export function validateGeneration(body) {
  const errors = [];

  const kind = typeof body?.kind === 'string' ? body.kind.trim().toLowerCase() : '';
  if (!GENERATION_KINDS.includes(kind)) {
    errors.push({ field: 'kind', message: `Generation kind must be one of: ${GENERATION_KINDS.join(', ')}.` });
  }

  const request = typeof body?.request === 'string' ? body.request.trim() : '';
  if (!request) errors.push({ field: 'request', message: 'Describe what you want to generate.' });
  else if (request.length > GENERATION_REQUEST_MAX_LENGTH) {
    errors.push({
      field: 'request',
      message: `Generation request must be ${GENERATION_REQUEST_MAX_LENGTH.toLocaleString('en-US')} characters or fewer.`,
    });
  }

  const selection = modelSelectionValidation(body);
  errors.push(...selection.errors);
  if (errors.length) throw new ValidationError(errors);

  return { kind, request, ...selection.normalized };
}

// ----------------------------------------------------------------------------
// Agent skill validation
//
// Expected input:
// { name: string, slug?: string, description?: string, content: string,
//   sourceUrl?: string, licenseSpdx?: string, attribution?: string }
// ----------------------------------------------------------------------------
function normalizeSkillSlug(input) {
  return (input ?? '')
    .toString()
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_.-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 80);
}

function optionalText(body, camel, snake) {
  const value = body?.[camel] ?? body?.[snake];
  return typeof value === 'string' ? value.trim() || null : null;
}

function normalizeResourceTargetProfile(value, field, push) {
  const profile = typeof value === 'string' && value.trim() ? value.trim().toLowerCase() : 'all';
  if (!TARGET_PROFILES.includes(profile)) {
    push(field, `Must be one of: ${TARGET_PROFILES.join(', ')}.`);
    return 'all';
  }
  return profile;
}

export function validateAgentSkill(body) {
  const errors = [];
  const push = (field, message) => errors.push({ field, message });

  const name = typeof body?.name === 'string' ? body.name.trim() : '';
  if (!name) push('name', 'Skill name is required.');
  const targetProfile = normalizeResourceTargetProfile(
    body?.targetProfile ?? body?.target_profile,
    'targetProfile',
    push
  );

  const slug = normalizeSkillSlug(body?.slug || name);
  if (!slug) push('slug', 'Skill slug is required.');

  const content = typeof body?.content === 'string' ? body.content : '';
  if (!content.trim()) push('content', 'Content is required.');

  const sourceUrl = optionalText(body, 'sourceUrl', 'source_url');
  if (sourceUrl) {
    try {
      const parsed = new URL(sourceUrl);
      if (!['http:', 'https:'].includes(parsed.protocol)) {
        push('sourceUrl', 'Source URL must use http or https.');
      }
    } catch {
      push('sourceUrl', 'Source URL must be a valid URL.');
    }
  }

  if (errors.length) throw new ValidationError(errors);

  return {
    name,
    slug,
    description: typeof body?.description === 'string' ? body.description.trim() || null : null,
    content,
    sourceUrl,
    licenseSpdx: optionalText(body, 'licenseSpdx', 'license_spdx'),
    attribution: optionalText(body, 'attribution', 'attribution'),
    targetProfile,
  };
}

export function validateSeverityRanker(body) {
  const errors = [];
  const push = (field, message) => errors.push({ field, message });

  const name = typeof body?.name === 'string' ? body.name.trim() : '';
  if (!name) push('name', 'Ranker name is required.');
  const targetProfile = normalizeResourceTargetProfile(
    body?.targetProfile ?? body?.target_profile,
    'targetProfile',
    push
  );

  const content = typeof body?.content === 'string' ? body.content : '';
  if (!content.trim()) push('content', 'Content is required.');

  if (errors.length) throw new ValidationError(errors);

  return {
    name,
    description: typeof body?.description === 'string' ? body.description.trim() || null : null,
    content,
    targetProfile,
  };
}

// ----------------------------------------------------------------------------
// Scan validation
// ----------------------------------------------------------------------------
export function validateScanJobLimit(value, field = 'jobLimit') {
  if (value === undefined || value === null || `${value}`.trim() === '') return null;
  const text = typeof value === 'number' || typeof value === 'string' ? `${value}`.trim() : '';
  if (!/^\d+$/.test(text)) {
    throw new ValidationError([{ field, message: 'Maximum model jobs must be a whole number.' }]);
  }
  const limit = Number(text);
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > 1_000_000) {
    throw new ValidationError([{ field, message: 'Maximum model jobs must be between 1 and 1,000,000.' }]);
  }
  return limit;
}

// Normalize + validate a single repo reference (the scan target or a dependency).
// `localNames` is a Set of available local repo folder names (or null to skip the
// existence check). Pushes precise field errors under `prefix`.
function normalizeRepoRef(raw, localNames, push, prefix) {
  const kind = (raw?.kind ?? raw?.repo_kind ?? raw?.repoKind ?? 'remote').toString().trim();
  const rawRepoFull = (raw?.repo_full ?? raw?.repoFull ?? '').toString().trim();
  const commitSha = (raw?.commit_sha ?? raw?.commitSha ?? '').toString().trim();

  if (!REPO_KINDS.includes(kind)) {
    push(`${prefix}.kind`, `Repo kind must be one of: ${REPO_KINDS.join(', ')}.`);
    return { kind, repoFull: rawRepoFull, commitSha: commitSha || 'HEAD' };
  }
  if (kind === 'remote') {
    const repoFull = normalizeGithubRepo(rawRepoFull);
    if (!repoFull) push(`${prefix}.repo_full`, 'A repository is required.');
    else if (!isValidGithubRepoInput(repoFull))
      push(`${prefix}.repo_full`, 'Use a GitHub repo id or URL, e.g. org/repo or https://github.com/org/repo.');
    return { kind, repoFull, commitSha: commitSha || 'HEAD' };
  }
  // Local folders are snapshotted when the scan starts, so there is no commit selector.
  const repoFull = rawRepoFull;
  if (!repoFull) push(`${prefix}.repo_full`, 'Select a local repository.');
  else if (localNames && !localNames.has(repoFull))
    push(`${prefix}.repo_full`, `Local repository "${repoFull}" was not found.`);
  return { kind, repoFull, commitSha: LOCAL_SNAPSHOT_REVISION };
}

// Normalize a live web target (web app URL, a single domain, or a domain list).
// Repository scans never reach this function.
function normalizeWebTarget(kind, body, push) {
  const repoKind = WEB_REPO_KIND;
  const commitSha = LIVE_TARGET_REVISION;

  if (kind === 'web_app') {
    const url = normalizeWebTargetUrl(body?.target_url ?? body?.targetUrl ?? body?.root_url ?? body?.repo_full);
    if (!url) {
      push('target_url', 'Enter a valid http(s) URL, e.g. https://app.example.com.');
      return { kind: repoKind, repoFull: '', commitSha, spec: { kind, start_urls: [], entries: [] } };
    }
    return {
      kind: repoKind,
      repoFull: url,
      commitSha,
      spec: { kind, start_urls: [url], entries: [new URL(url).hostname] },
    };
  }

  if (kind === 'domain') {
    const domain = normalizeDomain(
      body?.target_domain ?? body?.targetDomain ?? body?.target_url ?? body?.targetUrl ?? body?.repo_full
    );
    if (!domain) push('target_domain', 'Enter a valid domain, e.g. example.com.');
    return {
      kind: repoKind,
      repoFull: domain,
      commitSha,
      spec: { kind, start_urls: [], entries: domain ? [domain] : [] },
    };
  }

  // domain_list
  const rawEntries = body?.target_domains ?? body?.targetDomains ?? body?.target_domain_list ?? body?.domain_list;
  const { entries, invalid } = normalizeDomainList(rawEntries);
  if (invalid.length) {
    const sample = invalid.slice(0, 5).join(', ');
    push(
      'target_domains',
      `Not valid domain(s): ${sample}${invalid.length > 5 ? ` and ${invalid.length - 5} more` : ''}.`
    );
  }
  if (!entries.length) push('target_domains', 'Add at least one domain.');
  return {
    kind: repoKind,
    repoFull: entries[0] || '',
    commitSha,
    spec: { kind, start_urls: [], entries },
  };
}

const AUTH_PROFILE_KINDS = ['cookie', 'bearer', 'basic', 'header', 'form'];
const AUTH_LABEL_RE = /^[a-z0-9][a-z0-9_-]{0,39}$/i;

// Auth profiles carry metadata only. Secrets stay in a 0600 file under the
// engine data dir; accepting them over the API would put them in Postgres and
// in request logs.
export function normalizeAuthProfiles(input, push, { allowIds = false } = {}) {
  if (input === undefined || input === null) return [];
  if (!Array.isArray(input)) {
    push('auth_profiles', 'auth_profiles must be an array.');
    return [];
  }
  const profiles = [];
  const labels = new Set();
  const ids = new Set();
  for (const [index, raw] of input.entries()) {
    const item = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
    const label = String(item.label ?? '').trim();
    if (!AUTH_LABEL_RE.test(label)) {
      push(`auth_profiles[${index}].label`, 'Label must be 1-40 characters: letters, numbers, _ or -.');
      continue;
    }
    const key = label.toLowerCase();
    if (labels.has(key)) {
      push(`auth_profiles[${index}].label`, `Duplicate auth profile label: ${label}.`);
      continue;
    }
    labels.add(key);
    const kind = String(item.kind ?? 'cookie')
      .trim()
      .toLowerCase();
    if (!AUTH_PROFILE_KINDS.includes(kind)) {
      push(`auth_profiles[${index}].kind`, `kind must be one of: ${AUTH_PROFILE_KINDS.join(', ')}.`);
      continue;
    }
    let id;
    if (allowIds && item.id !== undefined && item.id !== null && item.id !== '') {
      id = String(item.id).trim();
      if (!/^\d+$/.test(id) || BigInt(id) <= 0n) {
        push(`auth_profiles[${index}].id`, 'id must be a positive profile ID returned by this scan.');
        continue;
      }
      id = BigInt(id).toString();
      if (ids.has(id)) {
        push(`auth_profiles[${index}].id`, `Duplicate auth profile id: ${id}.`);
        continue;
      }
      ids.add(id);
    }
    if (
      item.secret !== undefined ||
      item.cookie !== undefined ||
      item.token !== undefined ||
      item.password !== undefined
    ) {
      push(
        `auth_profiles[${index}].secret`,
        'Secrets are not accepted by the API. Place a 0600 JSON file under the engine auth-profiles directory and pass only label/kind/role.'
      );
      continue;
    }
    const secretRef = String(item.secret_ref ?? item.secretRef ?? `${label}.json`).trim();
    if (!secretRef || secretRef.includes('/') || secretRef.includes('\\') || secretRef.startsWith('.')) {
      push(`auth_profiles[${index}].secret_ref`, 'secret_ref must be a plain filename.');
      continue;
    }
    const mailboxRaw = item.mailbox_connection_id ?? item.mailboxConnectionId;
    let mailboxConnectionId = null;
    if (mailboxRaw !== undefined && mailboxRaw !== null && mailboxRaw !== '') {
      const mailboxText = String(mailboxRaw).trim();
      if (!/^\d+$/.test(mailboxText) || BigInt(mailboxText) <= 0n) {
        push(`auth_profiles[${index}].mailbox_connection_id`, 'mailbox_connection_id must be a positive mailbox id.');
        continue;
      }
      mailboxConnectionId = BigInt(mailboxText).toString();
    }
    if (kind === 'form' && !mailboxConnectionId) {
      // A form profile can still use TOTP from its secret file. Email based
      // challenges remain an explicit coverage gap until a mailbox is linked.
    }
    profiles.push({
      ...(id ? { id } : {}),
      label,
      kind,
      role:
        String(item.role ?? '')
          .trim()
          .slice(0, 40) || null,
      secretRef,
      mailboxConnectionId,
      status: 'missing',
    });
  }
  return profiles;
}

function normalizeControlledTestObjects(input, authProfiles, scopePolicy, push) {
  if (input === undefined || input === null) return [];
  if (!Array.isArray(input)) {
    push('controlled_test_objects', 'controlled_test_objects must be an array.');
    return [];
  }
  const labels = new Set(authProfiles.map((profile) => profile.label));
  const objects = [];
  const seen = new Set();
  for (const [index, raw] of input.entries()) {
    const item = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
    const normalizedUrl = normalizeWebTargetUrl(item.url ?? item.endpoint_url ?? item.endpointUrl);
    let url = normalizedUrl;
    const ownerLabel = String(item.owner_label ?? item.ownerLabel ?? '').trim();
    const attackerLabel = String(item.attacker_label ?? item.attackerLabel ?? '').trim();
    const responseMarker = String(item.response_marker ?? item.responseMarker ?? '');
    const propertyName = String(item.property_name ?? item.propertyName ?? '').trim();
    const parameterNames = [];
    if (url) {
      const parsedUrl = new URL(url);
      for (const key of parsedUrl.searchParams.keys()) if (!parameterNames.includes(key)) parameterNames.push(key);
      parsedUrl.search = '';
      for (const key of parameterNames) parsedUrl.searchParams.append(key, '');
      url = parsedUrl.toString();
    }
    if (!url) push(`controlled_test_objects[${index}].url`, 'Enter the exact URL for the controlled test object.');
    else if (scopeHostState(scopePolicy, new URL(url).hostname) !== 'attackable') {
      push(
        `controlled_test_objects[${index}].url`,
        'The controlled object URL must be on an attackable in-scope host.'
      );
    }
    if (!labels.has(ownerLabel)) {
      push(`controlled_test_objects[${index}].owner_label`, 'Choose an owner identity from the scan auth profiles.');
    }
    if (!labels.has(attackerLabel) || attackerLabel === ownerLabel) {
      push(`controlled_test_objects[${index}].attacker_label`, 'Choose a different configured test identity.');
    }
    if (responseMarker.length < 8 || responseMarker.length > 128 || /[\r\n]/.test(responseMarker)) {
      push(
        `controlled_test_objects[${index}].response_marker`,
        'Use a synthetic marker of 8–128 characters on one line.'
      );
    }
    if (propertyName && (propertyName.length > 100 || !/^[A-Za-z0-9_$.-]+$/.test(propertyName))) {
      push(`controlled_test_objects[${index}].property_name`, 'property_name must be a short JSON field path.');
      continue;
    }
    if (
      !url ||
      !labels.has(ownerLabel) ||
      !labels.has(attackerLabel) ||
      ownerLabel === attackerLabel ||
      responseMarker.length < 8 ||
      responseMarker.length > 128 ||
      /[\r\n]/.test(responseMarker)
    )
      continue;
    const key = `${url}\n${ownerLabel}\n${attackerLabel}`;
    if (seen.has(key)) continue;
    seen.add(key);
    objects.push({ url, ownerLabel, attackerLabel, responseMarker, ...(propertyName ? { propertyName } : {}) });
  }
  return objects;
}

function normalizeTargetRequestHeaders(input, scopePolicy, push) {
  if (input === undefined || input === null) return [];
  if (!Array.isArray(input)) {
    push('target_request_headers', 'target_request_headers must be an array of name/value entries.');
    return [];
  }
  if (input.length > 20) push('target_request_headers', 'Provide at most 20 custom request headers.');
  const forbidden = new Set([
    'authorization',
    'proxy-authorization',
    'cookie',
    'set-cookie',
    'host',
    'content-length',
    'connection',
    'keep-alive',
    'proxy-connection',
    'transfer-encoding',
    'upgrade',
    'te',
    'trailer',
  ]);
  const allowedHosts = (scopePolicy?.hosts || [])
    .filter((host) => host.state === 'attackable')
    .map((host) => host.value);
  const seen = new Set();
  const headers = [];
  for (const [index, raw] of input.slice(0, 20).entries()) {
    const item = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
    const name = String(item.name ?? '').trim();
    const value = String(item.value ?? '');
    if (!/^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,128}$/.test(name)) {
      push(`target_request_headers[${index}].name`, 'Header name contains invalid characters.');
      continue;
    }
    const normalized = name.toLowerCase();
    if (forbidden.has(normalized) || normalized.startsWith('proxy-') || normalized.startsWith('sec-')) {
      push(
        `target_request_headers[${index}].name`,
        'This header is reserved or could expose credentials outside the intended target flow.'
      );
      continue;
    }
    if (seen.has(normalized)) {
      push(`target_request_headers[${index}].name`, 'Header names must be unique, ignoring case.');
      continue;
    }
    seen.add(normalized);
    if (!value || value.length > 4096 || /[^\x20-\x7e]/.test(value)) {
      push(
        `target_request_headers[${index}].value`,
        'Header value must be non-empty, at most 4 KiB, and contain no control line breaks.'
      );
      continue;
    }
    let hosts = allowedHosts;
    if (item.hosts !== undefined) {
      if (!Array.isArray(item.hosts) || item.hosts.length === 0) {
        push(`target_request_headers[${index}].hosts`, 'Select at least one attackable host for this header.');
        continue;
      }
      hosts = [...new Set(item.hosts.map(normalizeScopeHost).filter(Boolean))];
      if (hosts.some((host) => scopeHostState(scopePolicy, host) !== 'attackable')) {
        push(`target_request_headers[${index}].hosts`, 'Custom headers may only be sent to attackable in-scope hosts.');
        continue;
      }
    }
    if (!hosts.length) {
      push(`target_request_headers[${index}].hosts`, 'No attackable hosts are available for this header.');
      continue;
    }
    headers.push({ name, value, hosts });
  }
  if (headers.reduce((sum, header) => sum + header.name.length + header.value.length, 0) > 8192) {
    push('target_request_headers', 'Combined custom header data may not exceed 8 KiB.');
    return [];
  }
  return headers;
}

export function validateScan(body, { localNames = null } = {}) {
  const errors = [];
  const push = (field, message) => errors.push({ field, message });

  const workflowId = body?.workflowId ?? body?.workflow_id;
  if (workflowId === undefined || workflowId === null || `${workflowId}`.trim() === '')
    push('workflowId', 'A workflow is required.');
  const postScriptId = body?.postScriptId ?? body?.post_script_id;
  if (postScriptId === undefined || postScriptId === null || `${postScriptId}`.trim() === '')
    push('postScriptId', 'A post-script is required.');
  let jobLimit = null;
  try {
    jobLimit = validateScanJobLimit(body?.jobLimit ?? body?.job_limit);
  } catch (error) {
    if (error instanceof ValidationError) errors.push(...error.errors);
    else throw error;
  }

  // Target: a repository (remote git URL or a local folder under
  // LOCAL_REPOS_PATH), or a live web target. Repository remains the default so
  // existing clients that omit target_kind keep working.
  const targetKind = (body?.target_kind ?? body?.targetKind ?? 'repository').toString().trim() || 'repository';
  if (!TARGET_KINDS.includes(targetKind)) {
    push('target_kind', `Target kind must be one of: ${TARGET_KINDS.join(', ')}.`);
  }
  const requestedTargetProfile = body?.target_profile ?? body?.targetProfile;
  if (LIVE_WEB_TARGET_KINDS.includes(targetKind) && requestedTargetProfile && requestedTargetProfile !== 'web2') {
    push('target_profile', 'Live web targets always use the Web2 hunt profile.');
  }
  if (
    targetKind === 'repository' &&
    requestedTargetProfile &&
    !REPOSITORY_HUNT_PROFILES.includes(String(requestedTargetProfile).trim().toLowerCase())
  ) {
    push('target_profile', `Repository hunt profile must be one of: ${REPOSITORY_HUNT_PROFILES.join(', ')}.`);
  }
  const targetProfile = targetProfileForScan(targetKind, requestedTargetProfile);

  let target;
  let targetSpec = null;
  let scopePolicy = null;
  let targetRequestHeaders = [];
  let authProfiles = [];
  let dependencies = [];
  if (targetKind === 'repository') {
    target = normalizeRepoRef(
      { kind: body?.repo_kind ?? body?.repoKind, repo_full: body?.repo_full, commit_sha: body?.commit_sha },
      localNames,
      push,
      'target'
    );

    // dependencies: an array of structured repo refs (remote URL+commit, or local).
    // Back-compat: a comma/space separated string is treated as remote URLs.
    let depInputs = [];
    if (Array.isArray(body?.dependencies)) depInputs = body.dependencies;
    else if (typeof body?.dependencies === 'string') {
      depInputs = body.dependencies
        .split(/[\s,]+/)
        .map((s) => s.trim())
        .filter(Boolean)
        .map((s) => ({ kind: 'remote', repo_full: s }));
    }
    dependencies = depInputs.map((dep, i) =>
      normalizeRepoRef(
        typeof dep === 'string' ? { kind: 'remote', repo_full: dep } : dep,
        localNames,
        push,
        `dependencies[${i}]`
      )
    );
  } else {
    target = normalizeWebTarget(targetKind, body, push);
    targetSpec = target.spec;
    const hasDependencies = Array.isArray(body?.dependencies)
      ? body.dependencies.length > 0
      : typeof body?.dependencies === 'string' && body.dependencies.trim() !== '';
    if (hasDependencies) {
      push('dependencies', 'Dependencies are only supported for repository targets.');
    }
    // Scope defaults to the operator's entries marked attackable; anything
    // discovered later stays blocked until the operator allows it.
    const scope = normalizeScopePolicy(body?.scope_policy ?? body?.scopePolicy, {
      entries:
        targetKind === 'domain'
          ? targetSpec.entries.flatMap((domain) =>
              domain.startsWith('*.') || /^\d+(\.\d+){3}$/.test(domain) ? [domain] : [domain, `*.${domain}`]
            )
          : targetSpec.entries,
      startUrls: targetSpec.start_urls,
    });
    errors.push(...scope.errors);
    scopePolicy = scope.policy;
    targetRequestHeaders = normalizeTargetRequestHeaders(
      body?.target_request_headers ?? body?.targetRequestHeaders,
      scopePolicy,
      push
    );
    const context = parseWebContextFiles(body?.web_context_files ?? body?.webContextFiles, scopePolicy);
    for (const message of context.errors) push('web_context_files', message);
    if (context.endpoints.length) targetSpec.context_endpoints = context.endpoints;
    if (context.files.length || context.endpoints.length || context.excluded > 0) {
      targetSpec.context_inventory = {
        files: context.files,
        imported_endpoints: context.endpoints.length,
        excluded_out_of_scope: context.excluded,
      };
    }
    authProfiles = normalizeAuthProfiles(body?.auth_profiles ?? body?.authProfiles, push);
    const controlledObjects = normalizeControlledTestObjects(
      body?.controlled_test_objects ?? body?.controlledTestObjects,
      authProfiles,
      scopePolicy,
      push
    );
    if (controlledObjects.length) {
      targetSpec.controlled_test_objects = controlledObjects;
      const endpoints = new Map(
        (targetSpec.context_endpoints || []).map((endpoint) => [`${endpoint.method} ${endpoint.url}`, endpoint])
      );
      for (const object of controlledObjects) {
        const key = `GET ${object.url}`;
        const objectParams = [...new URL(object.url).searchParams.keys()];
        const endpoint = endpoints.get(key) || {
          url: object.url,
          method: 'GET',
          params: [],
          source: 'controlled_test_object',
          context_file: 'controlled-test-object',
          workflow_hints: ['controlled_test_object'],
        };
        endpoint.params = [...new Set([...(endpoint.params || []), ...objectParams])];
        endpoint.workflow_hints = [...new Set([...(endpoint.workflow_hints || []), 'controlled_test_object'])];
        endpoints.set(key, endpoint);
      }
      targetSpec.context_endpoints = [...endpoints.values()];
    }
  }
  if (targetKind === 'repository' && (body?.scope_policy ?? body?.scopePolicy) !== undefined) {
    push('scope_policy', 'Scope policies are only supported for live web targets.');
  }
  if (targetKind === 'repository' && (body?.target_request_headers ?? body?.targetRequestHeaders) !== undefined) {
    push('target_request_headers', 'Custom target request headers are only supported for live web targets.');
  }
  if (
    targetKind === 'repository' &&
    (body?.auth_profiles ?? body?.authProfiles) !== undefined &&
    (body?.auth_profiles ?? body?.authProfiles) !== null
  ) {
    push('auth_profiles', 'Auth profiles are only supported for live web targets.');
  }

  const selection = modelSelectionValidation(body);
  errors.push(...selection.errors);

  // configuration: accept object or JSON string.
  let configuration = {};
  if (body?.configuration && typeof body.configuration === 'object') configuration = body.configuration;
  else if (typeof body?.configuration === 'string' && body.configuration.trim()) {
    try {
      configuration = JSON.parse(body.configuration);
    } catch {
      push('configuration', 'Configuration is not valid JSON.');
    }
  }

  // severity_ranker: required concatenated markdown ruleset for ranking findings.
  const severityRanker = (body?.severity_ranker ?? body?.severityRanker ?? '').toString();
  if (!severityRanker.trim() && targetKind === 'repository') push('severity_ranker', 'A severity ranker is required.');

  // extra: optional object (or JSON string) of values required by the selected prompts.
  // Required-key presence is enforced in the route, where the workflow is known.
  let extra = {};
  if (body?.extra && typeof body.extra === 'object') extra = body.extra;
  else if (typeof body?.extra === 'string' && body.extra.trim()) {
    try {
      extra = JSON.parse(body.extra);
    } catch {
      push('extra', 'Extra is not valid JSON.');
    }
  }

  if (errors.length) throw new ValidationError(errors);

  return {
    workflowId,
    postScriptId,
    targetKind,
    targetProfile,
    targetSpec,
    scopePolicy,
    targetRequestHeaders,
    authProfiles,
    repoKind: target.kind,
    repoFull: target.repoFull,
    commitSha: target.commitSha,
    repoScope:
      (body?.repo_scope ?? (targetKind === 'repository' ? 'full repository' : 'web target')).toString().trim() ||
      (targetKind === 'repository' ? 'full repository' : 'web target'),
    dependencies, // [{ kind, repoFull, commitSha }]
    configuration,
    ...selection.normalized,
    severityRanker,
    extra,
    jobLimit,
  };
}

export function validateScanRuntimeSettings(body, current = {}) {
  return validateProspectiveScanRuntimeSettings(body, current).data;
}

export function validateProspectiveScanRuntimeSettings(body, current = {}) {
  const data = {};
  const hasOwn = (key) => Object.prototype.hasOwnProperty.call(body || {}, key);
  const hasModel = hasOwn('model');
  const hasProvider = hasOwn('model_provider') || hasOwn('modelProvider');
  const hasHarness = hasOwn('harness');
  const hasThinkingEffort = hasOwn('thinking_effort') || hasOwn('thinkingEffort');

  if (!hasModel && !hasProvider && !hasHarness && !hasThinkingEffort) {
    return { data, selection: null };
  }

  const selection = validateModelSelection({
    model: hasModel ? body?.model : current.model,
    model_provider: hasProvider ? (body?.model_provider ?? body?.modelProvider) : current.modelProvider,
    harness: hasHarness ? body?.harness : current.harness,
    thinking_effort: hasThinkingEffort ? (body?.thinking_effort ?? body?.thinkingEffort) : current.thinkingEffort,
  });

  if (hasModel) data.model = selection.model;
  if (hasProvider) data.modelProvider = selection.modelProvider;
  if (hasHarness) data.harness = selection.harness;
  if (hasThinkingEffort) data.thinkingEffort = selection.thinkingEffort;

  return { data, selection };
}
