/**
 * Self-Improvement Loop — Post-Scan Skills Compounding Engine
 *
 * Inspired by Trail of Bits' skills repo, CertiK's living knowledge base,
 * and the PAH principle that "expertise compounds as code."
 *
 * Architecture:
 *   1. Skill Extraction Engine — Extracts reusable skills (detection patterns,
 *      exclusion rules, error-handling fragments, optimization hints) from each scan.
 *   2. Role-Specific Maturity Matrix — Assesses maturity against role-specific
 *      dimensions (engineer, auditor, researcher).
 *   3. Skills Compounding Graph — Tracks version bumps, reuse, dependency chains.
 *   4. Hackathon Sprint Engine — Focused improvement sprints targeting biggest gap.
 *   5. Improvement History — Rich history of extracted skills, maturity, sprints.
 *
 * Skills stored in agent_skills with prefix `improve-`. Compounding metadata in scan extras.
 */
import { createHash } from 'node:crypto';
import { prisma } from '../db.js';

// ── Constants ────────────────────────────────────────────────────────────────

const SKILL_PREFIX = 'improve-';
const PAH_STATE_ORDER = Object.freeze(['candidate','static_signal','runtime_confirmed','production_exploitable','reportable','payable','submission_ready']);
const ROLE_KEYS = Object.freeze(['engineer','auditor','researcher']);

/** Compact dimension definitions: [role][dimensionName] = [level1label, level2label, ...] */
const DIM_LABELS = {
  engineer: {
    'Autonomous Execution': ['Manual — each step requires human approval','Scripted — fixed automation, no error recovery','Supervised — auto-runs with human oversight on failures','Autonomous — self-healing error recovery and retry','Orchestrated — agents spawn subagents dynamically'],
    'Tool Building': ['None — uses only built-in tools','Ad hoc — creates one-off scripts per scan','Reusable — builds tools shared across scans','Versioned — tools have versions, changelogs, tests','Ecosystem — tools composed into pipelines with automated testing'],
    'Agent Pipeline': ['Linear — single agent per scan','Sequential — agents run in fixed order','Conditional — agent routing depends on findings','Parallel — agents fan out across targets simultaneously','Adaptive — pipeline topology changes per target'],
    'Sandbox Mastery': ['None — runs everything on bare metal','Basic — containerized execution for PoCs','Isolated — per-scan sandboxes with resource limits','Reproducible — pinned environments with artifact capture','Fork-aware — uses mainnet fork contexts for preconditions'],
    'Speed Optimization': ['Unoptimized — scans run end-to-end every time','Caching — reuses results from previous scans','Early exit — stops when confidence threshold met','Adaptive depth — adjusts based on target complexity','Predictive — estimates cost and optimizes resource allocation'],
  },
  auditor: {
    'Detection Depth': ['Surface — only obvious patterns detected','Pattern-based — grep/slither-level detection','Systematic — per-class checklists with coverage tracking','Deep — adversarial reasoning with runtime PoCs','Predictive — anticipates novel vulnerability classes'],
    'State Machine Adherence': ['None — no state tracking','Manual — states assigned by hand post-scan','Guided — semi-automated transitions with validation','Automated — full state machine with artifact validation','Self-correcting — auto-demotes when evidence invalidated'],
    'Chain Composition': ['None — findings treated in isolation','Manual — chains identified during review','Pattern-based — tooling proposes chain candidates','Automated — chains built and confirmed with PoCs','Cross-campaign — chains span multiple protocols'],
    'Gate Application': ['None — gates not applied','Manual — gates checked by human reviewer','Checklist — gates verified against program rules','Automated — scripted gate validation with artifacts','Proactive — gate analysis runs in parallel with scanning'],
    'Report Quality': ['Raw — unformatted agent output','Structured — consistent format with severity','Contextualized — code references, exploit flows','Submission-ready — PoCs, production paths, payout calcs','Executive — tailored for devs, mgmt, program'],
  },
  researcher: {
    'Novel Discovery': ['Known-only — finds pre-configured classes','Adaptive — adjusts prompts mid-scan for new patterns','Cross-class — finds overlaps between vulnerability classes','Zero-day — identifies novel attack patterns','Trend-setting — findings lead to new bug bounty categories'],
    'Economic Reasoning': ['None — no economic analysis','Basic — identifies obvious economic preconditions','Game-theoretic — models attacker/defender incentives','Quantitative — computes profit/loss scenarios for exploits','Predictive — anticipates economic attack surfaces'],
    'Cross-Protocol Analysis': ['Isolated — each protocol independently','Dependency-aware — maps external dependencies manually','Compositional — traces data/asset flows between protocols','Automated — cross-protocol reachability analysis','Ecosystem-wide — models systemic risk across DeFi'],
    'Exploit PoC': ['None — no PoC artifacts','Conceptual — describes exploit without code','Partial — PoC with forge dependencies that does not fully pass','Working — passing Foundry test in sandbox','Production — runs against production fork with realistic preconditions'],
    'Knowledge Contribution': ['None — no knowledge shared','Internal — adds findings to local scan extras','Pattern library — contributes to shared pattern repository','Published — produces consumable skill artifacts for agents','Community — contributes to open-source security tooling'],
  },
};

/** Descriptions for each dimension */
const DIM_DESCS = {
  engineer: {
    'Autonomous Execution': 'Agent executes multi-step workflows without human intervention',
    'Tool Building': 'Creates and improves tools (grep patterns, scanners, PoC templates)',
    'Agent Pipeline': 'Chains subagents into effective scanning pipelines',
    'Sandbox Mastery': 'Effectively uses sandboxed execution environments',
    'Speed Optimization': 'Reduces scan time through parallelism, caching, early termination',
  },
  auditor: {
    'Detection Depth': 'Depth and accuracy of vulnerability detection',
    'State Machine Adherence': 'Correct use of the PAH finding state machine',
    'Chain Composition': 'Connects low-severity findings into high-impact exploit chains',
    'Gate Application': 'Correctly applies reportability, payability, and production gates',
    'Report Quality': 'Clarity, completeness, and actionability of audit reports',
  },
  researcher: {
    'Novel Discovery': 'Finds vulnerability classes the system was not configured to find',
    'Economic Reasoning': 'Analyzes economic incentives, game theory, and MEV opportunities',
    'Cross-Protocol Analysis': 'Analyzes interactions across multiple protocols and dependencies',
    'Exploit PoC': 'Produces working proof-of-concept exploits',
    'Knowledge Contribution': 'Contributes findings/techniques back to shared knowledge base',
  },
};

const SPRINT_TWISTS = [
  'No LLM — use only grep, Slither, and static analysis',
  'Time-boxed: complete in half the normal duration',
  'All findings must include a working Foundry PoC',
  'Focus on a single vulnerability class in depth',
  'Cross-protocol: find a chain involving at least 2 dependencies',
  'Economic-only: only MEV, liquidation, and economic preconditions',
  'Zero false positives — every claim must be runtime_confirmed',
  'Novel-only: reject any finding matching an existing skill pattern',
  'Reverse-engineer: work from exploit outcome backward to root cause',
  'Composition sprint: chain all findings into a single exploit flow',
];

// ── Helpers ──────────────────────────────────────────────────────────────────

function skillSlug(name, desc, srcScan) {
  return `${SKILL_PREFIX}${createHash('sha256').update(`${name}::${desc}::${srcScan}`,'utf8').digest('hex').slice(0,24)}`;
}

function classifyFromText(text) {
  const l = (text||'').toLowerCase();
  if (/\breentran|\bcallback\b|\bexternal call\b/i.test(l)) return 'reentrancy';
  if (/\boracle\b|\bprice feed\b|\btwap\b/i.test(l)) return 'oracle';
  if (/\bflash\s*loan|\bflashloan/i.test(l)) return 'flash_loan';
  if (/\baccess\b.*\bcontrol|\bpermission|\bauthorization\b|\bonlyowner\b/i.test(l)) return 'access_control';
  if (/\bgovernance\b|\bdao\b|\bproposal\b|\bvoting\b/i.test(l)) return 'governance';
  if (/\barithmetic\b|\boverflow\b|\bunderflow\b|\bprecision\b|\brounding\b/i.test(l)) return 'arithmetic';
  if (/\bliquidat/i.test(l)) return 'liquidation';
  if (/\bcross.?chain\b|\bbridge\b|\brelay\b/i.test(l)) return 'cross_chain';
  if (/\bdonat/i.test(l)) return 'donation';
  if (/\bdepeg\b|\bpeg\b|\bstablecoin\b/i.test(l)) return 'depeg';
  if (/\bfront.?run\b|\bmev\b|\bmempool\b/i.test(l)) return 'mev';
  if (/\bdos\b|\bgrief\b|\bgas\b.*\blimit/i.test(l)) return 'dos';
  if (/\bupgrade\b|\bproxy\b|\bimplementation\b/i.test(l)) return 'upgrade';
  if (/\binit(ialization)?\b|\bconstructor\b/i.test(l)) return 'initialization';
  if (/\binvariant\b|\bconstant.?product\b|\bxy\s*=\s*k\b/i.test(l)) return 'invariant';
  return 'general';
}

function escapeRegex(s) { return (s||'').replace(/[.*+?^${}()|[\]\\]/g,'\\$&'); }

function groupBy(arr, fn) { const g={}; for(const i of arr){const k=fn(i); if(!g[k]) g[k]=[]; g[k].push(i); } return g; }

function countBy(arr, p) { const c={}; for(const i of arr){const v=i[p]||'unknown'; c[v]=(c[v]||0)+1;} return c; }

/** Extract meaningful key terms from text */
function extractKeyTerms(text) {
  const stopwords = new Set(['the','a','an','is','are','was','were','be','been','being','have','has','had','do','does','did','will','would','could','should','may','might','must','shall','can','this','that','these','those','it','its','they','them','their','we','us','our','you','your','he','she','him','her','his','and','or','but','if','because','as','of','at','by','for','with','about','against','between','into','through','during','before','after','above','below','from','to','up','down','in','out','on','off','over','under','again','further','then','once','not','no','nor','so','yet','both','either','neither','function','contract','address','uint','int','bool','string','mapping','public','private','internal','external','view','pure','payable','override','virtual','abstract','interface','library','using']);
  const words = ((text||'').toLowerCase()).split(/[^a-z0-9_-]+/).filter(Boolean);
  return [...new Set(words.filter(w=>w.length>=4&&!stopwords.has(w)))].slice(0,8);
}

function detectionPrompt(vulnClass, json) {
  const prompts = {
    reentrancy: 'Check for reentrancy:\n1. Identify external calls (call/send/transfer/delegatecall)\n2. Verify checks-effects-interactions\n3. Check reentrancy guards\n4. Test recursive call scenarios',
    access_control: 'Check access control:\n1. Identify onlyOwner/modifier-protected functions\n2. Check missing authorization in critical functions\n3. Verify role assignment/revocation logic\n4. Test with alternative callers',
    oracle: 'Check oracle dependency:\n1. Identify price feed sources\n2. Verify fallback oracle mechanisms\n3. Check single-point-of-failure in price sources\n4. Test manipulated price scenarios',
    arithmetic: 'Check arithmetic:\n1. Identify unchecked arithmetic blocks\n2. Verify precision handling in division\n3. Check rounding direction (favor user vs protocol)\n4. Test edge case values (max, min, zero)',
    mev: 'Check MEV exposure:\n1. Identify ordering-sensitive operations\n2. Check frontrunning protection\n3. Verify slippage controls\n4. Test sandwich attack scenarios',
    governance: 'Check governance:\n1. Identify proposal creation/execution flow\n2. Check vote manipulation (flash loans)\n3. Verify timelock bypass protections\n4. Test malicious proposal scenarios',
  };
  return prompts[vulnClass] || `Analyze ${vulnClass}:\nContext: ${json.title||''}\n${(json.description||'').slice(0,500)}\n1. Confirm exploitability\n2. Identify preconditions\n3. Build minimal PoC\n4. Check production path feasibility`;
}

// ── Skill Persistence ────────────────────────────────────────────────────────

async function upsertSkill(data) {
  const slug = data.slug || skillSlug(data.name, data.description, data.sourceScanId);
  const existing = await prisma.agentSkill.findUnique({ where: { slug } });

  const payload = {
    description: data.description,
    category: data.category,
    vulnerabilityClass: data.vulnerabilityClass || 'general',
    prompt: data.prompt || null,
    grepPatterns: data.grepPatterns || [],
    constraints: data.constraints || null,
    verification: data.verification || null,
    effectiveness: data.effectiveness ?? 0.5,
    useCount: (data.useCount ?? 0) + 1,
    sourceScanId: data.sourceScanId,
    parentSkillId: data.parentSkillId || null,
    version: existing ? (existing.version || 0) + 1 : 1,
    updatedAt: new Date().toISOString(),
  };

  if (existing) {
    await prisma.agentSkill.update({
      where: { slug },
      data: { name: data.name, description: data.description || existing.description, content: JSON.stringify(payload) },
    });
    payload.version = (existing.version || 0) + 1;
  } else {
    await prisma.agentSkill.create({ data: { slug, name: data.name, description: data.description||'', content: JSON.stringify(payload) } });
  }

  return {
    id: slug, slug, name: data.name, description: data.description||'',
    version: payload.version, category: payload.category,
    vulnerabilityClass: payload.vulnerabilityClass, prompt: payload.prompt,
    grepPatterns: payload.grepPatterns, constraints: payload.constraints,
    verification: payload.verification, effectiveness: payload.effectiveness,
    useCount: payload.useCount, sourceScanId: payload.sourceScanId,
    parentSkillId: payload.parentSkillId,
    createdAt: existing ? existing.insertedAt.toISOString() : new Date().toISOString(),
    updatedAt: payload.updatedAt,
  };
}

async function getSkillBySlug(slug) {
  const row = await prisma.agentSkill.findUnique({ where: { slug } });
  if (!row) return null;
  const p = typeof row.content === 'string' ? JSON.parse(row.content) : row.content;
  return { id: slug, slug: row.slug, name: row.name, description: row.description,
    version: p.version??1, category: p.category, vulnerabilityClass: p.vulnerabilityClass||'general',
    prompt: p.prompt||null, grepPatterns: p.grepPatterns||[], constraints: p.constraints||null,
    verification: p.verification||null, effectiveness: p.effectiveness??0.5, useCount: p.useCount??0,
    sourceScanId: p.sourceScanId||null, parentSkillId: p.parentSkillId||null,
    createdAt: row.insertedAt.toISOString(), updatedAt: p.updatedAt||row.updatedAt.toISOString() };
}

// ═══════════════════════════════════════════════════════════════════════════════
//  1. SKILL EXTRACTION ENGINE
// ═══════════════════════════════════════════════════════════════════════════════

export async function extractSkillsFromScan(scanId) {
  const scan = await prisma.scan.findUnique({ where: { id: scanId }, select: { id: true, model: true, harness: true, extras: true } });
  if (!scan) return [];

  const vulnerabilities = await prisma.vulnerability.findMany({ where: { scanId }, select: { id: true, pahState: true, rank: true, jsonAnswer: true, pahStateHistory: true } });
  const steps = await prisma.stepMetadata.findMany({ where: { scanId, kind: 'step' }, orderBy: [{ id: 'asc' }], select: { id: true, stepId: true, status: true, phase: true, error: true, runTimeMs: true } });
  const skills = [];

  // A. Detection skills from confirmed findings
  const confirmed = vulnerabilities.filter(v => !['candidate','rejected'].includes(v.pahState||''));
  for (const vuln of confirmed.slice(0, 8)) {
    const json = vuln.jsonAnswer||{};
    const text = ((json.title||'') + ' ' + (json.description||'')).toLowerCase();
    const vc = classifyFromText(text);
    const kws = extractKeyTerms(text);
    const skill = await upsertSkill({
      name: `Detect: ${vc} (${json.severity||'medium'})`,
      description: `Detection from ${vc} finding: "${json.title||'untitled'}" at state ${vuln.pahState}`,
      category: 'detection', vulnerabilityClass: vc,
      prompt: detectionPrompt(vc, json),
      grepPatterns: kws.map(t => `\\b${escapeRegex(t)}\\b`),
      constraints: { scanModel: scan.model, scanHarness: scan.harness },
      verification: `forge test --match-contract ${vc}PoC -vvv`,
      effectiveness: (vuln.pahState === 'runtime_confirmed' || vuln.pahState === 'production_exploitable') ? 0.8 : 0.5,
      sourceScanId: scanId.toString(),
    });
    skills.push(skill);
  }

  // B. Exclusion skills from rejected findings
  const rejected = vulnerabilities.filter(v => v.pahState === 'rejected' || (v.pahState === 'candidate' && v.rank && v.rank > 50));
  for (const vuln of rejected.slice(0, 5)) {
    const json = vuln.jsonAnswer||{};
    const text = ((json.title||'') + ' ' + (json.description||'')).toLowerCase();
    const vc = classifyFromText(text);
    const hist = Array.isArray(vuln.pahStateHistory) ? vuln.pahStateHistory : [];
    const rejectionReasons = hist.filter(h => h.to === 'rejected' || h.to === 'candidate').map(h => h.reason||h.error||'').filter(Boolean).join('; ');
    const skill = await upsertSkill({
      name: `Exclude: ${vc} false positive`,
      description: `Exclusion for ${vc} FP: "${json.title||'untitled'}". Reason: ${rejectionReasons||'rank-based demotion'}`,
      category: 'exclusion', vulnerabilityClass: vc,
      prompt: `DO NOT flag as ${vc}: ${json.title||''}. ${(json.description||'').slice(0,200)}`,
      grepPatterns: extractKeyTerms(text).map(t => escapeRegex(t)),
      constraints: { context: rejectionReasons||'rank-based exclusion', sourceFinding: vuln.id.toString() },
      verification: null, effectiveness: 0.3, sourceScanId: scanId.toString(),
    });
    skills.push(skill);
  }

  // C. Error-handling skills from failed steps
  const failed = steps.filter(s => s.status === 'failed');
  const errGroups = groupBy(failed, s => s.error ? s.error.split(/\n/)[0].slice(0, 120) : 'unknown_error');
  for (const [errSig, errSteps] of Object.entries(errGroups)) {
    if (errSteps.length < 2) continue;
    const phases = [...new Set(errSteps.map(s => s.phase||'unknown'))];
    const skill = await upsertSkill({
      name: `Handle: ${errSig.slice(0, 60)}`,
      description: `Recurring error (${errSteps.length}x) during ${phases.join(',')}. Error: ${errSig}`,
      category: 'workflow', vulnerabilityClass: 'general',
      prompt: `On error "${errSig.slice(0,100)}":\n1. Retry with simpler model\n2. Split step into smaller sub-steps\n3. Fall back to cached result\n4. Skip and continue with available data`,
      grepPatterns: errSig.length < 80 ? [escapeRegex(errSig.slice(0,80))] : [],
      constraints: { errorSignature: errSig.slice(0,200), count: errSteps.length, phases },
      verification: null, effectiveness: Math.min(0.8, 0.3 + errSteps.length * 0.1),
      sourceScanId: scanId.toString(),
    });
    skills.push(skill);
  }

  // D. Optimization hints from time bottlenecks
  const completed = steps.filter(s => s.status === 'completed' && s.runTimeMs);
  if (completed.length >= 3) {
    const total = completed.reduce((sum,s) => sum + Number(s.runTimeMs), 0);
    for (const step of completed) {
      const pct = Number(step.runTimeMs) / total;
      if (pct > 0.35) {
        const skill = await upsertSkill({
          name: `Optimize: ${step.phase||`step ${step.stepId}`} bottleneck`,
          description: `Step "${step.phase||step.stepId}" consumed ${Math.round(pct*100)}% of scan time (${Math.round(Number(step.runTimeMs)/1000)}s)`,
          category: 'optimization', vulnerabilityClass: 'general',
          prompt: `To optimize "${step.phase||step.stepId}":\n1. Use parallel sub-agents\n2. Reduce depth\n3. Cache prior results`,
          grepPatterns: [], constraints: { phase: step.phase||`step_${step.stepId}`, pct: Math.round(pct*100), timeMs: Number(step.runTimeMs) },
          verification: null, effectiveness: 0.4, sourceScanId: scanId.toString(),
        });
        skills.push(skill);
      }
    }
  }

  // Store skill refs in scan extras
  const extras = (scan.extras||{});
  const existing = extras.extractedSkills || [];
  const refs = skills.map(s => ({ id: s.id, name: s.name, category: s.category, vulnerabilityClass: s.vulnerabilityClass, version: s.version, extractedAt: new Date().toISOString() }));
  for (const ref of refs) { const i = existing.findIndex(r => r.id === ref.id); if (i >= 0) existing[i] = ref; else existing.push(ref); }
  await prisma.scan.update({ where: { id: scanId }, data: { extras: { ...(typeof extras === 'object' ? extras : {}), extractedSkills: existing, lastSkillExtraction: new Date().toISOString() } } });

  return skills;
}

// ═══════════════════════════════════════════════════════════════════════════════
//  2. MAIN ANALYSIS ENTRY POINT
// ═══════════════════════════════════════════════════════════════════════════════

export async function analyzeScanForImprovements(scanId) {
  const scan = await prisma.scan.findUnique({ where: { id: scanId }, select: { id: true, model: true, modelProvider: true, harness: true, status: true, extras: true } });
  if (!scan) return { error: 'Scan not found.' };

  const steps = await prisma.stepMetadata.findMany({ where: { scanId, kind: 'step' }, orderBy: [{ id: 'asc' }], select: { id: true, stepId: true, status: true, phase: true, error: true, runTimeMs: true, model: true, harness: true, thinkingEffort: true } });
  const vulnerabilities = await prisma.vulnerability.findMany({ where: { scanId }, select: { id: true, pahState: true, rank: true, jsonAnswer: true, pahStateHistory: true } });

  const skills = await extractSkillsFromScan(scanId);

  const failedSteps = steps.filter(s => s.status === 'failed');
  const confirmedFindings = vulnerabilities.filter(v => !['candidate','rejected'].includes(v.pahState||''));
  const stateCounts = {};
  for (const v of vulnerabilities) { const s = v.pahState||'candidate'; stateCounts[s] = (stateCounts[s]||0)+1; }

  const completed = steps.filter(s => s.status === 'completed' && s.runTimeMs);
  const totalRuntimeMs = completed.reduce((sum,s) => sum + Number(s.runTimeMs), 0);

  const scanStats = {
    totalSteps: steps.length, completedSteps: completed.length, failedSteps: failedSteps.length,
    confirmedFindings: confirmedFindings.length, totalFindings: vulnerabilities.length,
    stateDistribution: stateCounts,
    maxStateReached: Math.max(...vulnerabilities.map(v => PAH_STATE_ORDER.indexOf(v.pahState||'candidate')), 0),
    totalRuntimeMs, avgStepTimeMs: completed.length > 0 ? totalRuntimeMs / completed.length : 0,
    skillsExtracted: skills.length, model: scan.model, harness: scan.harness, modelProvider: scan.modelProvider,
  };

  const extras = (scan.extras||{});
  await prisma.scan.update({ where: { id: scanId }, data: { extras: { ...(typeof extras === 'object' ? extras : {}), lastScanStats: scanStats, lastAnalysisAt: new Date().toISOString() } } });

  return { scanId: scanId.toString(), totalSteps: steps.length, failedSteps: failedSteps.length,
    confirmedFindings: confirmedFindings.length, skillsExtracted: skills.length,
    skills: skills.slice(0, 20), scanStats, assessedAt: new Date().toISOString() };
}

// ═══════════════════════════════════════════════════════════════════════════════
//  3. ROLE-SPECIFIC MATURITY MATRIX
// ═══════════════════════════════════════════════════════════════════════════════

export function assessMaturity(scanStats, role = 'all') {
  if (!scanStats || typeof scanStats !== 'object') {
    return { overallLevel:0, overallLabel:'No data — scan not analyzed', dimensions:[], role,
      nextSteps:[], skillGaps:[], assessedAt: new Date().toISOString() };
  }
  const roles = role === 'all' ? ROLE_KEYS : [role].filter(r => ROLE_KEYS.includes(r));
  if (roles.length === 0) return { overallLevel:0, overallLabel:`Unknown role: "${role}"`, dimensions:[], role, nextSteps:[], skillGaps:[], assessedAt: new Date().toISOString() };

  const allDims = [];
  for (const r of roles) {
    for (const [dimName, _labels] of Object.entries(DIM_LABELS[r]||{})) {
      const score = scoreDimension(dimName, scanStats);
      const levels = DIM_LABELS[r][dimName];
      allDims.push({
        role: r, name: dimName, description: (DIM_DESCS[r]||{})[dimName]||'',
        level: score, label: levels[Math.min(score-1, levels.length-1)]||'Not assessed',
        next: score < 5 ? levels[Math.min(score, levels.length-1)]||null : null,
      });
    }
  }

  const overallLevel = allDims.length > 0 ? Math.round(allDims.reduce((s,d) => s+d.level, 0) / allDims.length) : 0;
  const overallLabel = overallLevel <= 1 ? 'Level 1 — Getting Started' : overallLevel === 2 ? 'Level 2 — Developing' : overallLevel === 3 ? 'Level 3 — Proficient' : overallLevel === 4 ? 'Level 4 — Advanced' : 'Level 5 — AI-Native';
  const sorted = [...allDims].filter(d => d.next).sort((a,b) => a.level - b.level);
  const nextSteps = sorted.slice(0, 3).map(d => ({ dimension: d.name, role: d.role, current: d.label, next: d.next, gap: `Advance from "${d.label}" to "${d.next}"` }));
  const skillGaps = allDims.filter(d => d.level <= 1).map(d => ({ dimension: d.name, role: d.role, currentLevel: d.level, gap: d.label }));

  return { overallLevel, overallLabel, dimensions: allDims, role, nextSteps, skillGaps, assessedAt: new Date().toISOString() };
}

function scoreDimension(name, s) {
  switch (name) {
    case 'Autonomous Execution': { const r = s.totalSteps > 0 ? s.completedSteps / s.totalSteps : 0; return r >= 0.95 ? 5 : r >= 0.85 ? 4 : r >= 0.7 ? 3 : r >= 0.5 ? 2 : 1; }
    case 'Tool Building': { const c = s.skillsExtracted||0; return c >= 15 ? 5 : c >= 10 ? 4 : c >= 5 ? 3 : c >= 2 ? 2 : 1; }
    case 'Agent Pipeline': { const st = s.totalSteps||0; return st >= 15 ? 5 : st >= 10 ? 4 : st >= 6 ? 3 : st >= 3 ? 2 : 1; }
    case 'Sandbox Mastery': { const c = s.confirmedFindings||0; return c >= 8 ? 5 : c >= 5 ? 4 : c >= 3 ? 3 : c >= 1 ? 2 : 1; }
    case 'Speed Optimization': { const t = s.avgStepTimeMs||0; if (t > 0 && t < 10000) return 5; if (t < 30000) return 4; if (t < 60000) return 3; if (t < 120000) return 2; return 1; }
    case 'Detection Depth': { const mx = s.maxStateReached??0, cf = s.confirmedFindings||0; let b = mx >= 6 ? 5 : mx >= 4 ? 4 : mx >= 3 ? 3 : mx >= 2 ? 2 : 1; if (cf >= 5 && b < 5) b++; return b; }
    case 'State Machine Adherence': { const d = s.stateDistribution||{}; if (d.rejected > 0 && s.maxStateReached >= 3) return 5; if (s.maxStateReached >= 3) return 4; if (s.maxStateReached >= 2) return 3; if (s.totalFindings > 0) return 2; return 1; }
    case 'Chain Composition': { const c = s.confirmedFindings||0; return c >= 6 ? 5 : c >= 4 ? 4 : c >= 2 ? 3 : c >= 1 ? 2 : 1; }
    case 'Gate Application': { const mx = s.maxStateReached??0; return mx >= 6 ? 5 : mx >= 5 ? 4 : mx >= 4 ? 3 : mx >= 3 ? 2 : 1; }
    case 'Report Quality': { const t = s.totalFindings||0, c = s.confirmedFindings||0; if (t > 0 && c/t >= 0.5 && s.maxStateReached >= 4) return 5; if (t > 0 && c/t >= 0.3) return 4; if (t > 0 && c > 0) return 3; if (t > 0) return 2; return 1; }
    case 'Novel Discovery': { const d = s.stateDistribution||{}; return Math.min(Object.keys(d).filter(k => !['candidate','rejected'].includes(k)).length, 5) || 1; }
    case 'Economic Reasoning': { const d = s.stateDistribution||{}; const he = d.mev||d.liquidation||d.depeg||d.oracle; if (he && s.confirmedFindings >= 3) return 5; if (he && s.confirmedFindings >= 1) return 4; if (s.confirmedFindings >= 5) return 3; if (s.confirmedFindings >= 2) return 2; return 1; }
    case 'Cross-Protocol Analysis': { const d = s.stateDistribution||{}; if (d.cross_chain||d.bridge) return 4; if (s.totalFindings >= 8) return 3; if (s.totalFindings >= 3) return 2; return 1; }
    case 'Exploit PoC': { const mx = s.maxStateReached??0; return mx >= 3 ? 4 : mx >= 2 ? 3 : mx >= 1 ? 2 : 1; }
    case 'Knowledge Contribution': { const c = s.skillsExtracted||0; return c >= 12 ? 5 : c >= 8 ? 4 : c >= 4 ? 3 : c >= 1 ? 2 : 1; }
    default: return 1;
  }
}

// ═══════════════════════════════════════════════════════════════════════════════
//  4. SKILLS COMPOUNDING GRAPH
// ═══════════════════════════════════════════════════════════════════════════════

export async function getCompoundingGraph(scanIds) {
  if (!scanIds || scanIds.length === 0) return { nodes: [], edges: [] };

  const scans = await prisma.scan.findMany({
    where: { id: { in: scanIds.map(id => BigInt(id)) } },
    select: { id: true, extras: true, insertedAt: true },
    orderBy: [{ insertedAt: 'asc' }],
  });

  const scanSkillMap = {};
  const allSlugs = new Set();
  for (const scan of scans) {
    const refs = (scan.extras||{}).extractedSkills || [];
    const slugs = new Set(refs.map(r => r.id));
    scanSkillMap[scan.id.toString()] = slugs;
    for (const s of slugs) allSlugs.add(s);
  }

  const nodes = [];
  const nodeMap = {};
  for (const slug of allSlugs) {
    const skill = await getSkillBySlug(slug);
    if (skill) {
      const node = { id: skill.id, name: skill.name, version: skill.version, category: skill.category, vulnerabilityClass: skill.vulnerabilityClass, scanCount: 0 };
      nodeMap[slug] = node;
      nodes.push(node);
    }
  }
  for (const slugs of Object.values(scanSkillMap)) { for (const s of slugs) { if (nodeMap[s]) nodeMap[s].scanCount++; } }

  const edges = [];
  // Dependency edges from parentSkillId
  for (const node of nodes) {
    const skill = await getSkillBySlug(node.id).catch(() => null);
    if (skill && skill.parentSkillId && nodeMap[skill.parentSkillId]) {
      edges.push({ from: skill.parentSkillId, to: node.id, type: 'derived_from' });
    }
  }
  // Reuse edges: skill used across scans
  const scanOrder = scans.map(s => s.id.toString());
  for (const slug of allSlugs) {
    const present = scanOrder.filter(sid => (scanSkillMap[sid]||new Set()).has(slug));
    for (let i = 1; i < present.length; i++) edges.push({ from: present[i-1], to: present[i], type: 'reuse', skill: slug });
  }
  // Version bump edges
  for (const slug of allSlugs) {
    const verMap = {};
    for (const [sid, slugs] of Object.entries(scanSkillMap)) { if (slugs.has(slug) && nodeMap[slug]) verMap[sid] = nodeMap[slug].version; }
    const ordered = Object.keys(verMap).sort((a,b) => scanOrder.indexOf(a) - scanOrder.indexOf(b));
    for (let i = 1; i < ordered.length; i++) {
      if (verMap[ordered[i]] > verMap[ordered[i-1]]) {
        edges.push({ from: ordered[i-1], to: ordered[i], type: 'version_bump', skill: slug, fromVersion: verMap[ordered[i-1]], toVersion: verMap[ordered[i]] });
      }
    }
  }

  return { nodes, edges };
}

// ═══════════════════════════════════════════════════════════════════════════════
//  5. HACKATHON SPRINT ENGINE
// ═══════════════════════════════════════════════════════════════════════════════

function genTasks(dimension) {
  const base = [
    { name: 'Reconnaissance', h: 2 },
    { name: 'Surface mapping', h: 2 },
    { name: 'Deep dive: hypothesis generation', h: 4 },
    { name: 'PoC development', h: 6 },
    { name: 'Cross-check and validation', h: 2 },
    { name: 'Report and skill extraction', h: 2 },
  ];
  const custom = {
    'Detection Depth':    { 2: { name: 'Build vulnerability class checklist', h: 4 }, 3: { name: 'Write Foundry PoC for each class', h: 6 } },
    'Chain Composition':  { 2: { name: 'Map data/control flow between findings', h: 4 }, 3: { name: 'Build chained exploit PoC', h: 8 } },
    'Gate Application':   { 1: { name: 'Load and analyze program rules', h: 3 }, 3: { name: 'Apply gates 2.5, 3, and 4', h: 6 }, 4: { name: 'Validate gate artifacts', h: 3 } },
    'Exploit PoC':        { 2: { name: 'Write PoC for highest-severity finding', h: 5 }, 3: { name: 'Iterate PoC until passing on fork', h: 8 } },
    'Autonomous Execution': { 0: { name: 'Audit pipeline for failure points', h: 3 }, 2: { name: 'Implement error recovery handlers', h: 5 }, 3: { name: 'Add retry with exponential backoff', h: 4 } },
    'Tool Building':      { 2: { name: 'Extract reusable grep patterns', h: 3 }, 3: { name: 'Package prompts into skill artifacts', h: 4 }, 4: { name: 'Write tests for detection tools', h: 4 } },
    'Report Quality':     { 2: { name: 'Structure findings in submission format', h: 3 }, 3: { name: 'Add exploit flow diagrams and references', h: 4 }, 4: { name: 'Review for different audiences', h: 3 } },
    'Economic Reasoning': { 2: { name: 'Analyze tokenomics and incentives', h: 5 }, 3: { name: 'Model profit/loss for exploits', h: 6 } },
    'Novel Discovery':    { 2: { name: 'Research emerging vulnerability patterns', h: 4 }, 3: { name: 'Apply creative adversarial reasoning', h: 6 }, 4: { name: 'Validate novel findings with PoCs', h: 4 } },
  };
  const overrides = custom[dimension];
  if (overrides) { for (const [idx, t] of Object.entries(overrides)) { base[parseInt(idx)] = t; } }
  return base.map((t, i) => ({ step: i+1, name: t.name, estimatedHours: t.h, estimatedDays: Math.round((t.h/8)*10)/10 }));
}

export async function generateSprintPlan(scanId) {
  const analysis = await analyzeScanForImprovements(scanId);
  if (analysis.error) return { objective: 'Cannot generate sprint plan — scan not found.', twist: 'N/A', duration: 'N/A', tasks: [], outcomes: [], targetGap: null };

  const maturity = assessMaturity(analysis.scanStats, 'all');
  const gaps = maturity.nextSteps || [];
  let targetGap = gaps.length > 0 ? gaps[0] : null;

  if (!targetGap) {
    const sorted = [...(maturity.dimensions||[])].sort((a,b) => a.level - b.level);
    if (sorted.length > 0 && sorted[0].level < 5) {
      targetGap = { dimension: sorted[0].name, role: sorted[0].role, current: sorted[0].label, next: sorted[0].next||'Master this', gap: `Improve "${sorted[0].name}"` };
    } else {
      targetGap = { dimension: 'Overall Maturity', role: 'all', current: maturity.overallLabel, next: 'Level 5 — AI-Native', gap: 'Continue raising overall maturity' };
    }
  }

  const objective = `Sprint: Elevate "${targetGap.dimension}" in ${targetGap.role} role. Current: "${targetGap.current}". Target: "${targetGap.next}".`;
  const twistIdx = (scanId.toString().length + targetGap.dimension.length) % SPRINT_TWISTS.length;
  const tasks = genTasks(targetGap.dimension);

  return {
    objective,
    twist: SPRINT_TWISTS[twistIdx],
    duration: '2-3 days',
    tasks,
    outcomes: [
      `Advance "${targetGap.dimension}" from current state to next level`,
      `Extract at least 3 new skills related to ${targetGap.dimension.toLowerCase()}`,
      `Achieve maturity improvement of at least +1 in the target dimension`,
      `Produce sprint report with before/after comparison`,
    ],
    targetGap: { dimension: targetGap.dimension, role: targetGap.role, current: targetGap.current, target: targetGap.next },
  };
}

// ═══════════════════════════════════════════════════════════════════════════════
//  6. IMPROVEMENT HISTORY
// ═══════════════════════════════════════════════════════════════════════════════

export async function getImprovementHistory(scanId) {
  const scan = await prisma.scan.findUnique({ where: { id: scanId }, select: { id: true, extras: true, insertedAt: true, updatedAt: true } });
  if (!scan) return [];

  const extras = scan.extras || {};
  const history = [];

  const extracted = extras.extractedSkills || [];
  if (extracted.length > 0) {
    history.push({ type: 'skill_extraction', timestamp: extras.lastSkillExtraction||scan.updatedAt.toISOString(), data: { skillsExtracted: extracted.length, skills: extracted.slice(0,20), categories: countBy(extracted, 'category') } });
  }

  const stats = extras.lastScanStats;
  if (stats) {
    const mAll = assessMaturity(stats, 'all');
    history.push({ type: 'maturity_assessment', timestamp: extras.lastAnalysisAt||scan.updatedAt.toISOString(), data: { overallLevel: mAll.overallLevel, overallLabel: mAll.overallLabel, dimensions: mAll.dimensions, nextSteps: mAll.nextSteps, skillGaps: mAll.skillGaps } });
    for (const role of ROLE_KEYS) {
      const mRole = assessMaturity(stats, role);
      history.push({ type: 'maturity_assessment_role', role, timestamp: extras.lastAnalysisAt||scan.updatedAt.toISOString(), data: { overallLevel: mRole.overallLevel, overallLabel: mRole.overallLabel, dimensions: mRole.dimensions, nextSteps: mRole.nextSteps } });
    }
  }

  if (extras.lastAnalysisAt) {
    history.push({ type: 'scan_analysis', timestamp: extras.lastAnalysisAt, data: { totalSteps: stats?.totalSteps, failedSteps: stats?.failedSteps, confirmedFindings: stats?.confirmedFindings, skillsExtracted: stats?.skillsExtracted, totalRuntimeMs: stats?.totalRuntimeMs } });
  }

  const prior = await prisma.scan.findMany({ where: { extras: { path: ['extractedSkills'], not: null }, id: { not: scanId } }, select: { id: true }, orderBy: [{ updatedAt: 'desc' }], take: 10 });
  if (prior.length > 0) {
    const allIds = [scanId.toString(), ...prior.map(s => s.id.toString())];
    const graph = await getCompoundingGraph(allIds);
    history.push({ type: 'compounding_graph', timestamp: new Date().toISOString(), data: { nodeCount: graph.nodes.length, edgeCount: graph.edges.length, scansIncluded: allIds.length, topSkills: [...graph.nodes].sort((a,b) => b.scanCount - a.scanCount).slice(0,10) } });
  }

  return history.sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp));
}
