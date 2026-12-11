/**
 * Narrow Private Workflows -- Agent Role Routing System
 *
 * Inspired by: Azimuth's 3-agent pipeline (explorer->hunter->verifier),
 * Trail of Bits' 84 specialized agents, and the PAH subagent architecture.
 *
 * A "narrow workflow" restricts analysis to specific files/contracts/functions/
 * vulnerability classes and routes work through a PIPELINE of specialized agents.
 * "Private" means zero retention after scan completion.
 */
import { prisma } from '../db.js';

// ═══════════════════════════════════════════════════════════════════
// CONSTANTS
// ═══════════════════════════════════════════════════════════════════

export const SCOPE_TYPES = Object.freeze({
  FILES: 'files', CONTRACTS: 'contracts', FUNCTIONS: 'functions',
  VULN_CLASSES: 'vuln_classes', MODULES: 'modules',
  FILE_FUNCTIONS: 'file_functions', CONTRACT_FUNCTIONS: 'contract_functions',
  CROSS_CONTRACT: 'cross_contract',
});

export const DEPTH_LEVELS = Object.freeze({ SHALLOW: 'shallow', MEDIUM: 'medium', DEEP: 'deep' });

export const AGENT_ROLES = Object.freeze({ EXPLORER: 'explorer', HUNTER: 'hunter', COMPOSER: 'composer' });

export const VULNERABILITY_CLASSES = Object.freeze([
  'reentrancy', 'access_control', 'oracle_manipulation', 'flash_loan',
  'arithmetic', 'logic_error', 'governance', 'timelock', 'cross_chain',
  'signature', 'donation', 'liquidation', 'depeg', 'frontrunning', 'mev',
  'dos', 'permission', 'initialization', 'upgrade', 'bridge',
  'sandwich', 'arbitrage', 'token_handling', 'proxy_pattern', 'price_feed', 'reward_math',
]);

// ═══════════════════════════════════════════════════════════════════
// AGENT REGISTRY
// ═══════════════════════════════════════════════════════════════════

const AGENTS = Object.freeze({
  'context-engine':      { role: 'explorer', tools: ['Read','Grep','Glob','LS'], packs: ['shared-protocol','core-agents','seam-agents'] },
  'sc-surface-mapper':   { role: 'explorer', tools: ['Read','Grep','Glob','LS'], packs: [] },
  'sc-vuln-hunter':      { role: 'hunter', tools: ['Read','Grep','Glob','LS','Execute'], packs: ['checklists'] },
  'exploit-agent':       { role: 'composer', tools: ['Read','Grep','Glob','LS','ApplyPatch','Execute'], packs: ['protocol-and-process','foundry-and-flashloans'] },
  'math-bug-engine':     { role: 'hunter', tools: ['Read','Grep','Glob','LS','ApplyPatch','Execute'], packs: ['analysis-lenses','formula-and-micro-extraction'] },
  'mev-adversary':       { role: 'hunter', tools: ['Read','Grep','Glob','LS'], packs: ['mindset-and-classes','mapping-process'] },
  'sc-exploit-builder':  { role: 'composer', tools: ['Read','Grep','Glob','LS','Edit','Create','Execute'], packs: [] },
  'sc-chain-composer':   { role: 'composer', tools: ['Read','Grep','Glob','LS','ApplyPatch','Execute'], packs: [] },
});

// ═══════════════════════════════════════════════════════════════════
// CLASS SKILL MAP (26 classes)
// Each entry: { agent, prompts[], grepPatterns[], checklists[] }
// ═══════════════════════════════════════════════════════════════════

const CLASS_SKILL_MAP = Object.freeze({
  reentrancy: {
    agent: 'sc-vuln-hunter',
    prompts: ['CEI violations in state-mutating functions with external calls','Cross-function reentrancy via shared stale state','Read-only reentrancy via ERC-721/1155 callbacks'],
    grepPatterns: ['\\.call\\{value:','\\.delegatecall\\{','safeTransferFrom','safeMint','_mint\\(','_burn\\(','nonReentrant'],
    checklists: ['03-reentrancy'],
  },
  access_control: {
    agent: 'sc-vuln-hunter',
    prompts: ['Privileged functions require access modifier or caller validation','RBAC escalation and self-assignment paths','Two-step ownership transfer safety'],
    grepPatterns: ['onlyOwner','onlyRole','require\\(msg\\.sender','tx\\.origin','grantRole','revokeRole','transferOwnership','AccessControl','Ownable'],
    checklists: ['01-access-control'],
  },
  oracle_manipulation: {
    agent: 'mev-adversary',
    prompts: ['AMM spot price as primary oracle without TWAP','Chainlink staleness and L2 sequencer uptime feed','TWAP window length and pool liquidity'],
    grepPatterns: ['getReserves\\(\\)','balanceOf\\(address\\(this\\)','latestRoundData','latestAnswer','updatedAt','secondsAgo','observe\\(','twap','oracle'],
    checklists: ['04-oracle-price'],
  },
  flash_loan: {
    agent: 'sc-vuln-hunter',
    prompts: ['Flash-loan callback caller validation','Protocol pricing manipulation via flash-loan','Repay logic bypass or sandwich'],
    grepPatterns: ['flashLoan','flashloan','onFlashLoan','IUniswapV2Callee','IUniswapV3FlashCallback','BalancerFlashLoan'],
    checklists: ['03-reentrancy','06-economic-logic'],
  },
  arithmetic: {
    agent: 'math-bug-engine',
    prompts: ['Division precision loss and rounding direction','mulDiv ordering preventing intermediate truncation','ERC-4626 share/asset rounding correctness'],
    grepPatterns: ['/\\s*[a-zA-Z]','\\bdiv\\b','\\bmul\\b','convertToAssets','convertToShares','previewDeposit','previewWithdraw','unchecked\\s*\\{'],
    checklists: ['02-arithmetic-safety'],
  },
  logic_error: {
    agent: 'sc-vuln-hunter',
    prompts: ['Conditional off-by-one, inverted branches, missing conditions','Loop bounds and iteration correctness','State machine invalid transitions'],
    grepPatterns: ['if\\s*\\(','require\\(','else\\s*\\{','for\\s*\\(','while\\s*\\(','!=','=='],
    checklists: [],
  },
  governance: {
    agent: 'sc-vuln-hunter',
    prompts: ['Proposal creation/execution bypass','Timelock delay on governance parameter changes','Vote delegation and quorum manipulation'],
    grepPatterns: ['propose','execute','queue','cancel','castVote','delegate','quorum','Governor','TimelockController'],
    checklists: ['01-access-control'],
  },
  timelock: {
    agent: 'sc-vuln-hunter',
    prompts: ['Timelock delay enforcement on critical ops','Direct admin bypass of timelock','Role assignments and proposer/executor separation'],
    grepPatterns: ['TimelockController','timelock','schedule','executeBatch','delay','MINIMUM_DELAY','GRACE_PERIOD'],
    checklists: ['01-access-control'],
  },
  cross_chain: {
    agent: 'sc-vuln-hunter',
    prompts: ['Message verification forgery','Replay attacks across chains or nonce management','Trusted bridge upgrade paths'],
    grepPatterns: ['chain\\.id','block\\.chainid','sourceChain','message\\.verify','verifyMessage','nonce','LZ_ENDPOINT'],
    checklists: ['12-cross-chain-xcm'],
  },
  signature: {
    agent: 'sc-vuln-hunter',
    prompts: ['EIP-712 domain separator and replay protection','Signature malleability protections','Nonce management for reuse prevention'],
    grepPatterns: ['ecrecover','ECDSA','signature','_hashTypedData','domainSeparator','toTypedDataHash','SigUtils'],
    checklists: [],
  },
  donation: {
    agent: 'sc-vuln-hunter',
    prompts: ['Donation-based share pricing manipulation','First-depositor inflation attack','Token balance changes manipulating protocol state'],
    grepPatterns: ['balanceOf\\(address\\(this\\)\\)','totalSupply\\(\\)','donate','skim','sync','convertToShares','convertToAssets'],
    checklists: ['02-arithmetic-safety','05-token-handling'],
  },
  liquidation: {
    agent: 'mev-adversary',
    prompts: ['Liquidation threshold rounding favor','Liquidation incentive sandwich extraction','Oracle staleness at liquidation'],
    grepPatterns: ['liquidate','liquidation','isLiquidatable','healthFactor','collateralFactor','LTV','liquidationIncentive'],
    checklists: ['06-economic-logic'],
  },
  depeg: {
    agent: 'mev-adversary',
    prompts: ['1:1 peg assumption without circuit breakers','Depeg handling in vault/share pricing','Rescue mechanisms for depeg scenarios'],
    grepPatterns: ['pegged','depeg','pegCheck','stable','equivalent','1e18','price\\(\\)','getPrice'],
    checklists: ['04-oracle-price','06-economic-logic'],
  },
  frontrunning: {
    agent: 'mev-adversary',
    prompts: ['Transaction ordering value extraction','Commit-reveal or minimum wait on sensitive ops','Observable pending state exploitation'],
    grepPatterns: ['commit','reveal','commitment','block\\.number','block\\.timestamp','submission','pending'],
    checklists: ['06-economic-logic'],
  },
  mev: {
    agent: 'mev-adversary',
    prompts: ['Ordering-sensitive surfaces map','Sandwich opportunities on user trades','Atomic griefing and rebalancing extraction'],
    grepPatterns: ['swap','addLiquidity','removeLiquidity','arbitrage','sandwich','slippage','minAmountOut','amountOutMin'],
    checklists: ['06-economic-logic'],
  },
  dos: {
    agent: 'sc-vuln-hunter',
    prompts: ['Unbounded loops hitting block gas limit','Griefing resistance and fund lock','Pausable function access control'],
    grepPatterns: ['for\\s*\\(','while\\s*\\(','gasleft\\(\\)','paused','whenNotPaused','pause\\(\\)','unbounded','array\\.length'],
    checklists: [],
  },
  permission: {
    agent: 'sc-vuln-hunter',
    prompts: ['Role assignment privilege escalation','DEFAULT_ADMIN_ROLE holder blast radius','Permanent permission freeze or brick'],
    grepPatterns: ['grantRole','revokeRole','renounceRole','DEFAULT_ADMIN_ROLE','hasRole','onlyRole','AccessControl'],
    checklists: ['01-access-control'],
  },
  initialization: {
    agent: 'sc-vuln-hunter',
    prompts: ['Re-initialization protection','Constructor-disable initializer pattern','Proxy initialization frontrunning'],
    grepPatterns: ['initialize\\(','initializer','onlyInitializing','Initializable','_disableInitializers','__gap','UUPSUpgradeable'],
    checklists: ['07-proxy-upgrade'],
  },
  upgrade: {
    agent: 'sc-vuln-hunter',
    prompts: ['Proxy admin and upgrade authorization','Storage layout compatibility on upgrade','UUPS vs transparent proxy tradeoffs'],
    grepPatterns: ['delegatecall','upgradeTo','upgradeToAndCall','UUPSUpgradeable','TransparentUpgradeableProxy','ProxyAdmin','_authorizeUpgrade'],
    checklists: ['07-proxy-upgrade'],
  },
  bridge: {
    agent: 'sc-vuln-hunter',
    prompts: ['Message verification in bridge contracts','Validator signature scheme','Fund lock/unlock balance consistency'],
    grepPatterns: ['lock\\b','unlock\\b','bridge\\b','sendMessage','receiveMessage','relay','validator','confirm'],
    checklists: ['12-cross-chain-xcm'],
  },
  sandwich: {
    agent: 'mev-adversary',
    prompts: ['AMM trade sandwich profit','User-set vs protocol-fixed slippage','MEV capture by protocol'],
    grepPatterns: ['swapExact','swapTokens','amountOutMin','amountInMax','slippage','deadline','sqrtPriceLimit'],
    checklists: ['06-economic-logic'],
  },
  arbitrage: {
    agent: 'mev-adversary',
    prompts: ['Cross-pool price differences third-party extraction','Built-in arbitrage favoring MEV searchers','Cross-protocol arbitrage surface'],
    grepPatterns: ['arbitrage','spread','priceDifference','WETH','factory','getAmountsOut','swapExactTokensForTokens'],
    checklists: ['06-economic-logic'],
  },
  token_handling: {
    agent: 'sc-vuln-hunter',
    prompts: ['Fee-on-transfer balance change accounting','Rebasing token vault/share compatibility','ERC-4626 inflation attack protection'],
    grepPatterns: ['balanceOf','transfer\\(','transferFrom','safeTransfer','safeTransferFrom','feeOnTransfer','_getBalance'],
    checklists: ['05-token-handling'],
  },
  proxy_pattern: {
    agent: 'sc-vuln-hunter',
    prompts: ['Storage collision proxy vs implementation','Function clashing protection','Implementation contract initialization'],
    grepPatterns: ['delegatecall','implementation\\(\\)','proxy','fallback\\(\\)','Proxy\\(','ERC1967','UPGRADE_INTERFACE_VERSION','__gap'],
    checklists: ['07-proxy-upgrade'],
  },
  price_feed: {
    agent: 'mev-adversary',
    prompts: ['Chainlink feed staleness and circuit-breaker','L2 sequencer uptime feed usage','Fallback oracle stale price acceptance'],
    grepPatterns: ['latestRoundData','updatedAt','answeredInRound','sequencerUptimeFeed','maxPrice','minPrice','priceDeviation'],
    checklists: ['04-oracle-price'],
  },
  reward_math: {
    agent: 'math-bug-engine',
    prompts: ['Reward rate precision loss over time','Distribution rounding protocol vs user favor','Vesting/release schedule consistency'],
    grepPatterns: ['reward','rewardRate','rewardPerToken','earned\\(','stake\\(','withdraw\\','getReward','claimRewards'],
    checklists: ['02-arithmetic-safety','06-economic-logic'],
  },
});

// ═══════════════════════════════════════════════════════════════════
// CORE FUNCTIONS
// ═══════════════════════════════════════════════════════════════════

export function validateNarrowScope(scope) {
  const errors = [], warnings = [];
  if (!scope || typeof scope !== 'object') {
    return { valid: false, errors: ['Scope must be an object.'], warnings };
  }

  const hasAny = ['files','contracts','functions','modules','vulnClasses','fileFunctions','contractFunctions']
    .some(k => Array.isArray(scope[k]) && scope[k].length > 0);
  if (!hasAny) errors.push('At least one scope restriction is required (files, contracts, functions, modules, vulnClasses, fileFunctions, or contractFunctions).');

  if (Array.isArray(scope.vulnClasses) && scope.vulnClasses.length > 0) {
    const invalid = scope.vulnClasses.filter(c => !VULNERABILITY_CLASSES.includes(c));
    if (invalid.length > 0) errors.push(`Unknown classes: ${invalid.join(', ')}. Valid: ${VULNERABILITY_CLASSES.join(', ')}`);
    const heavy = ['oracle_manipulation','cross_chain','mev'].filter(c => scope.vulnClasses.includes(c));
    if (heavy.length > 1) warnings.push(`Combining ${heavy.join(', ')} may exceed default budget.`);
  }

  if (scope.budget) {
    const b = scope.budget;
    if (b.maxFiles !== undefined && (typeof b.maxFiles !== 'number' || b.maxFiles < 1)) errors.push('budget.maxFiles must be a positive integer.');
    if (b.maxLoc !== undefined && (typeof b.maxLoc !== 'number' || b.maxLoc < 1)) errors.push('budget.maxLoc must be a positive integer.');
    if (b.maxTokens !== undefined && (typeof b.maxTokens !== 'number' || b.maxTokens < 1000)) errors.push('budget.maxTokens must be >= 1000.');
    if (b.reasoningEffort !== undefined && ![0,1,2,3].includes(b.reasoningEffort)) errors.push('budget.reasoningEffort must be 0-3.');
    if (b.maxDepth !== undefined && !['shallow','medium','deep'].includes(b.maxDepth)) errors.push('budget.maxDepth must be shallow/medium/deep.');
  }

  if (Array.isArray(scope.contracts) && Array.isArray(scope.modules)) warnings.push('Both contracts and modules specified; contracts take precedence.');
  if (Array.isArray(scope.fileFunctions) && !Array.isArray(scope.files)) errors.push('fileFunctions requires files.');
  if (Array.isArray(scope.contractFunctions) && !Array.isArray(scope.contracts)) errors.push('contractFunctions requires contracts.');

  return { valid: errors.length === 0, errors, warnings };
}

export function getAgentForClass(vulnClass) {
  const mapping = CLASS_SKILL_MAP[vulnClass];
  if (!mapping) return null;
  const def = AGENTS[mapping.agent];
  return { class: vulnClass, agentName: mapping.agent, role: def ? def.role : 'hunter',
    prompts: mapping.prompts, grepPatterns: mapping.grepPatterns, checklists: mapping.checklists,
    tools: def ? def.tools : [], packs: def ? def.packs : [] };
}

export function getPipelineAgentMap() {
  return Object.freeze({ agents: AGENTS, classMap: CLASS_SKILL_MAP, roles: AGENT_ROLES, scopeTypes: SCOPE_TYPES, depthLevels: DEPTH_LEVELS });
}

export function loadSkillsForClasses(vulnClasses) {
  if (!Array.isArray(vulnClasses) || vulnClasses.length === 0) {
    return { prompts: [], grepPatterns: [], agents: [], checklists: [], invalidClasses: [], classCount: 0 };
  }
  const valid = vulnClasses.filter(c => CLASS_SKILL_MAP[c]);
  const invalid = vulnClasses.filter(c => !CLASS_SKILL_MAP[c]);
  return {
    prompts: [...new Set(valid.flatMap(c => CLASS_SKILL_MAP[c].prompts))],
    grepPatterns: [...new Set(valid.flatMap(c => CLASS_SKILL_MAP[c].grepPatterns))],
    agents: [...new Set(valid.map(c => CLASS_SKILL_MAP[c].agent))],
    checklists: [...new Set(valid.flatMap(c => CLASS_SKILL_MAP[c].checklists))],
    invalidClasses: invalid, classCount: valid.length,
  };
}

// ═══════════════════════════════════════════════════════════════════
// BUDGET COMPUTATION
// ═══════════════════════════════════════════════════════════════════

export function computeScopeBudget(scope) {
  const fileCount = Array.isArray(scope?.files) ? scope.files.length
    : Array.isArray(scope?.contracts) ? scope.contracts.length * 2
    : Array.isArray(scope?.modules) ? scope.modules.length * 5 : 5;
  const locEstimate = scope?.budget?.maxLoc || Math.max(fileCount * 500, 1000);
  const vulnCount = Array.isArray(scope?.vulnClasses) ? scope.vulnClasses.length : 1;
  const depth = scope?.budget?.maxDepth || 'medium';
  const depthMul = depth === 'shallow' ? 0.5 : depth === 'deep' ? 2.0 : 1.0;

  const baseTokens = fileCount * 2000 + locEstimate * 2;
  const classTokens = vulnCount * 3000;
  const estimatedTokens = Math.round((baseTokens + classTokens) * depthMul);

  return {
    estimatedTokens,
    maxTokens: Math.min(Math.max(estimatedTokens, 4000), depth === 'deep' ? 64000 : 32000),
    reasoningEffort: depth === 'shallow' ? 0 : depth === 'medium' ? Math.min(vulnCount, 2) : Math.min(vulnCount, 3),
    maxSteps: (fileCount > 0 ? 3 : 2) + vulnCount * 2 + (vulnCount >= 2 ? 2 : 0),
    maxFiles: scope?.budget?.maxFiles || Math.min(fileCount, 50),
    maxLoc: locEstimate, depth,
    tokenBreakdown: { baseTokens, classTokens, total: estimatedTokens, depthMultiplier: depthMul },
  };
}

// ═══════════════════════════════════════════════════════════════════
// AGENT SELECTION BY SCOPE TYPE
// ═══════════════════════════════════════════════════════════════════

function selectAgentsByScopeType(scope) {
  const hasMulti = Array.isArray(scope?.contracts) && scope.contracts.length > 1;
  const hasModules = Array.isArray(scope?.modules) && scope.modules.length > 0;
  const hasFocused = Array.isArray(scope?.functions) && scope.functions.length > 0;
  const hasSingle = (Array.isArray(scope?.contracts) && scope.contracts.length === 1) ||
                    (Array.isArray(scope?.files) && scope.files.length === 1);

  if (hasMulti || hasModules) {
    return { explorer: ['context-engine','sc-surface-mapper'], hunter: ['sc-vuln-hunter'],
      composer: ['sc-chain-composer','exploit-agent'], strategy: 'cross_contract' };
  }
  if (hasFocused || hasSingle) {
    return { explorer: ['sc-surface-mapper'], hunter: ['sc-vuln-hunter'],
      composer: ['sc-exploit-builder'], strategy: 'focused' };
  }
  return { explorer: ['context-engine','sc-surface-mapper'], hunter: ['sc-vuln-hunter'],
    composer: ['exploit-agent','sc-chain-composer'], strategy: 'balanced' };
}

// ═══════════════════════════════════════════════════════════════════
// PIPELINE CREATION
// ═══════════════════════════════════════════════════════════════════

export function createAgentPipeline(scope) {
  const sv = validateNarrowScope(scope);
  if (!sv.valid) return { error: `Invalid scope: ${sv.errors.join('; ')}` };

  const budget = computeScopeBudget(scope);
  const classSkills = loadSkillsForClasses(scope?.vulnClasses || []);
  const sel = selectAgentsByScopeType(scope);

  const explorerPrompts = [];
  if (Array.isArray(scope?.files)) explorerPrompts.push(`Map surface in files: ${scope.files.join(', ')}`);
  if (Array.isArray(scope?.contracts)) explorerPrompts.push(`Analyze contracts: ${scope.contracts.join(', ')}`);
  if (Array.isArray(scope?.functions)) explorerPrompts.push(`Focus on functions: ${scope.functions.join(', ')}`);
  if (Array.isArray(scope?.modules)) explorerPrompts.push(`Explore module: ${scope.modules.join(', ')}`);
  if (classSkills.prompts.length > 0) explorerPrompts.push(`Context for classes: ${(scope?.vulnClasses||[]).join(', ')}`);

  const classSkillsMap = {};
  for (const c of (scope?.vulnClasses || [])) {
    const s = CLASS_SKILL_MAP[c];
    classSkillsMap[c] = s ? { prompts: s.prompts, grepPatterns: s.grepPatterns, agent: s.agent }
      : { prompts: [], grepPatterns: [], agent: 'sc-vuln-hunter' };
  }

  return {
    roles: {
      explorer: { agents: sel.explorer, prompts: explorerPrompts, depth: scope?.budget?.maxDepth || 'medium' },
      hunter: { agents: sel.hunter, vulnClasses: scope?.vulnClasses || [], prompts: classSkills.prompts.length ? classSkills.prompts : ['General vulnerability scan'], grepPatterns: classSkills.grepPatterns },
      composer: { agents: sel.composer, enabled: (scope?.vulnClasses||[]).length >= 2 || sel.strategy === 'cross_contract' },
    },
    budget, classSkills: classSkillsMap, strategy: sel.strategy,
  };
}

// ═══════════════════════════════════════════════════════════════════
// WORKFLOW CREATION
// ═══════════════════════════════════════════════════════════════════

export async function createNarrowWorkflow(options = {}) {
  const { name, description, scope, model = 'deepseek-v4-flash-free', modelProvider = 'opencode', harness = 'codex' } = options;

  const sv = validateNarrowScope(scope);
  if (!sv.valid) return { error: `Invalid scope: ${sv.errors.join('; ')}` };

  const pipeline = createAgentPipeline(scope);
  const budget = computeScopeBudget(scope);
  const classSkills = loadSkillsForClasses(scope?.vulnClasses || []);

  const label = (scope?.contracts || scope?.files || scope?.modules || ['target']).slice(0,3).join(', ');
  const cls = (scope?.vulnClasses || []).slice(0,2).join(', ');

  const roleStrs = [
    pipeline.roles.explorer.agents.join(', '),
    pipeline.roles.hunter.agents.join(', '),
    pipeline.roles.composer.agents.join(', '),
  ];

  return {
    name: name || `Narrow: ${label}${cls ? ` [${cls}]` : ''}`,
    description: description || `Narrow private workflow with ${pipeline.roles.hunter.vulnClasses.length||1} vuln class(es) via ${roleStrs.join(' -> ')}. Budget: ${budget.estimatedTokens.toLocaleString()} tokens, depth ${budget.depth}.`,
    pipeline,
    config: { model, modelProvider, harness, isNarrow: true, isPrivate: true, scope },
    budget, classSkills, warnings: sv.warnings,
  };
}

// ═══════════════════════════════════════════════════════════════════
// CONFIG HELPERS
// ═══════════════════════════════════════════════════════════════════

export function applyNarrowScopeToConfig(scanConfig, narrowScope) {
  const config = { ...scanConfig };
  if (Array.isArray(narrowScope.files)) {
    (config.scopes ??= {}).files = narrowScope.files;
  }
  if (Array.isArray(narrowScope.contracts)) {
    (config.scopes ??= {}).contracts = narrowScope.contracts;
  }
  if (Array.isArray(narrowScope.functions)) {
    (config.configuration ??= {}).focus_functions = narrowScope.functions;
  }
  if (Array.isArray(narrowScope.fileFunctions)) {
    (config.configuration ??= {}).file_functions = narrowScope.fileFunctions;
  }
  if (Array.isArray(narrowScope.modules)) {
    (config.scopes ??= {}).modules = narrowScope.modules;
  }
  if (narrowScope.budget?.maxFiles) {
    (config.configuration ??= {}).max_files = narrowScope.budget.maxFiles;
  }
  if (narrowScope.budget?.maxLoc) {
    (config.configuration ??= {}).max_loc = narrowScope.budget.maxLoc;
  }
  if (narrowScope.budget?.maxDepth) {
    (config.configuration ??= {}).max_depth = narrowScope.budget.maxDepth;
  }
  if (Array.isArray(narrowScope.vulnClasses)) {
    (config.configuration ??= {}).vuln_classes = narrowScope.vulnClasses;
  }
  config.isPrivate = true;
  config.isNarrow = true;
  return config;
}

export async function cleanupPrivateWorkspace(scanId) {
  if (!scanId) return { scanId: null, cleaned: false, error: 'scanId is required' };
  const existing = await prisma.scan.findUnique({ where: { id: scanId }, select: { extras: true } });
  await prisma.scan.update({
    where: { id: scanId },
    data: { extras: { ...((existing?.extras) || {}), privateWorkspace: true, workspaceCleanedAt: new Date().toISOString() } },
  });
  return { scanId: String(scanId), cleaned: true };
}

export function serializeNarrowWorkflow(config) {
  if (!config) return null;
  return { ...config, id: config.id || null, scope: config.scope || config.config?.scope || null,
    pipeline: config.pipeline || null, budget: config.budget || config.config?.budget || null,
    classSkills: config.classSkills || null, isNarrow: true, isPrivate: true, serializedAt: new Date().toISOString() };
}
