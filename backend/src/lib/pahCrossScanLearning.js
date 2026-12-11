/**
 * Cross-Scan Learning — Solodit-Powered RAG Knowledge Base
 *
 * Architecture:
 *   - Knowledge persisted via prisma.agentSkill records with slug prefix `kb-`
 *   - Solodit API (50,000+ audit findings) as primary external retrieval source
 *   - TF-IDF term vectors for embedding-free similarity matching
 *   - Multi-model consensus scoring (word overlap, n-gram Jaccard, TF-IDF cosine)
 *   - Auto-generated consumable skill artifacts for scan configuration
 *
 * Inspired by: CertiK's "living Knowledge Base", Trail of Bits' compounding
 * skills, Octane's continuous per-commit analysis, and the PAH state-machine
 * principle that every promotion needs an artifact.
 */
import { createHash } from 'node:crypto';
import { prisma } from '../db.js';

// ── Constants ────────────────────────────────────────────────────────────────

const KB_SLUG_PREFIX = 'kb-';

const SOLODIT_API_BASE = 'https://solodit.cyfrin.io/api/v1';
const SOLODIT_FALLBACK = 'https://solodit.cyfrin.io/api/findings';

const VULN_CLASSES = Object.freeze([
  'reentrancy',
  'oracle',
  'flash_loan',
  'access_control',
  'governance',
  'arithmetic',
  'liquidation',
  'cross_chain',
  'bridge',
  'signature',
  'donation',
  'depeg',
  'mev',
  'dos',
  'upgrade',
  'initialization',
  'general',
]);

const SEVERITY_LEVELS = Object.freeze([
  'critical',
  'high',
  'medium',
  'low',
  'informational',
]);

const STATE_VALUES = Object.freeze([
  'candidate',
  'static_signal',
  'runtime_confirmed',
  'production_exploitable',
  'reportable',
  'payable',
  'submission_ready',
  'rejected',
  'research_lead',
  'parked_advisory',
]);

const DEFAULT_SIMILARITY_ALGORITHMS = Object.freeze([
  'word_overlap',
  'ngram_jaccard',
  'tfidf_cosine',
]);

// ── Solodit Cache TTL (1 hour in ms) ─────────────────────────────────────────

const SOLODIT_CACHE_TTL_MS = 60 * 60 * 1000;

// ── Stopwords for TF-IDF ─────────────────────────────────────────────────────

const STOPWORDS = new Set([
  'a', 'an', 'the', 'and', 'or', 'but', 'in', 'on', 'at', 'to', 'for',
  'of', 'by', 'with', 'from', 'as', 'is', 'was', 'are', 'were', 'be',
  'been', 'being', 'have', 'has', 'had', 'do', 'does', 'did', 'will',
  'would', 'could', 'should', 'may', 'might', 'shall', 'can', 'need',
  'this', 'that', 'these', 'those', 'it', 'its', 'it\'s', 'we', 'our',
  'they', 'their', 'them', 'you', 'your', 'he', 'she', 'his', 'her',
  'not', 'no', 'nor', 'none', 'neither', 'so', 'if', 'then', 'than',
  'too', 'very', 'just', 'about', 'also', 'only', 'more', 'most',
  'some', 'any', 'each', 'every', 'all', 'both', 'few', 'many',
  'such', 'other', 'another', 'what', 'which', 'who', 'whom', 'where',
  'when', 'why', 'how', 'here', 'there', 'into', 'over', 'under',
  'up', 'down', 'out', 'off', 'through', 'during', 'before', 'after',
  'above', 'below', 'between', 'per', 'via', 'upon', 'let', 'get',
  'make', 'like', 'use', 'using', 'used', 'based', 'due', 'because',
  'while', 'since', 'until', 'against', 'without', 'within', 'along',
  'across', 'around', 'behind', 'beyond', 'inside', 'outside',
  'one', 'two', 'three', 'first', 'second', 'third', 'last', 'next',
  'may', 'might', 'must', 'shall', 'should', 'will', 'can', 'could',
  'set', 'function', 'contract', 'token', 'value', 'user', 'call',
]);

// ── Text Preprocessing ──────────────────────────────────────────────────────

/**
 * Tokenize and clean text: lowercase, split on non-alphanumeric, remove
 * stopwords and single-character tokens.
 */
function tokenize(text) {
  if (!text || typeof text !== 'string') return [];
  return text
    .toLowerCase()
    .split(/[^a-z0-9]+/g)
    .filter((t) => t.length > 1 && !STOPWORDS.has(t));
}

// ═══════════════════════════════════════════════════════════════════════════════
//  TF-IDF Term Frequency — Inverse Document Frequency
// ═══════════════════════════════════════════════════════════════════════════════

/**
 * Compute the term-frequency vector for a document (raw counts, then
 * normalized by max frequency in that document).
 *
 * Returns { term: tfValue, ... }
 */
function computeTf(text) {
  const tokens = tokenize(text);
  if (tokens.length === 0) return {};

  const counts = {};
  for (const t of tokens) {
    counts[t] = (counts[t] || 0) + 1;
  }

  // Normalize by max frequency in the document (augmented frequency)
  const maxFreq = Math.max(...Object.values(counts), 1);
  const tf = {};
  for (const [term, count] of Object.entries(counts)) {
    tf[term] = 0.5 + (0.5 * count) / maxFreq;
  }

  return tf;
}

/**
 * Compute inverse document frequency for a set of documents.
 * idf(t) = log(N / df(t)) where df(t) = number of documents containing t.
 *
 * @param {Array<Object>} docs - Array of { termVector: { term: tf, ... } }
 * @returns {Object} idf - { term: idfValue, ... }
 */
function computeIdf(docs) {
  const N = docs.length;
  if (N === 0) return {};

  const df = {}; // document frequency per term
  for (const doc of docs) {
    const terms = Object.keys(doc.termVector || {});
    const seen = new Set();
    for (const t of terms) {
      if (!seen.has(t)) {
        df[t] = (df[t] || 0) + 1;
        seen.add(t);
      }
    }
  }

  const idf = {};
  for (const [term, count] of Object.entries(df)) {
    idf[term] = Math.log(1 + (N - count + 0.5) / (count + 0.5)); // smoothed
  }

  return idf;
}

/**
 * Compute the full TF-IDF vector for a document given the IDF corpus.
 * tfidf(t, d) = tf(t, d) * idf(t)
 *
 * @param {string} text
 * @param {Object} idf - IDF lookup { term: idfValue }
 * @returns {Object} termVector - { term: tfidfValue, ... }
 */
function computeTfIdf(text, idf) {
  const tf = computeTf(text);
  const vector = {};
  for (const [term, tfVal] of Object.entries(tf)) {
    vector[term] = tfVal * (idf[term] || 1.0);
  }
  return vector;
}

/**
 * Cosine similarity between two term vectors.  Returns 0-1.
 */
function cosineSimilarity(vecA, vecB) {
  if (!vecA || !vecB) return 0;

  let dotProduct = 0;
  let magA = 0;
  let magB = 0;

  const allTerms = new Set([...Object.keys(vecA), ...Object.keys(vecB)]);
  for (const term of allTerms) {
    const a = vecA[term] || 0;
    const b = vecB[term] || 0;
    dotProduct += a * b;
    magA += a * a;
    magB += b * b;
  }

  const magnitude = Math.sqrt(magA) * Math.sqrt(magB);
  return magnitude === 0 ? 0 : dotProduct / magnitude;
}

/**
 * Word overlap similarity (intersection over union of token sets).  0-1.
 */
function wordOverlapSimilarity(textA, textB) {
  const tokensA = new Set(tokenize(textA));
  const tokensB = new Set(tokenize(textB));

  if (tokensA.size === 0 && tokensB.size === 0) return 0;

  let intersection = 0;
  for (const t of tokensA) {
    if (tokensB.has(t)) intersection++;
  }

  const union = new Set([...tokensA, ...tokensB]).size;
  return union === 0 ? 0 : intersection / union;
}

/**
 * N-gram Jaccard similarity.  Builds character-level n-grams (n=3 by default)
 * and computes Jaccard coefficient.
 */
function ngramJaccardSimilarity(textA, textB, n = 3) {
  const a = (textA || '').toLowerCase();
  const b = (textB || '').toLowerCase();

  function ngrams(str) {
    const set = new Set();
    if (str.length < n) {
      set.add(str);
      return set;
    }
    for (let i = 0; i <= str.length - n; i++) {
      set.add(str.slice(i, i + n));
    }
    return set;
  }

  const ngramsA = ngrams(a);
  const ngramsB = ngrams(b);

  if (ngramsA.size === 0 && ngramsB.size === 0) return 0;

  let intersection = 0;
  for (const ng of ngramsA) {
    if (ngramsB.has(ng)) intersection++;
  }

  const union = new Set([...ngramsA, ...ngramsB]).size;
  return union === 0 ? 0 : intersection / union;
}

// ═══════════════════════════════════════════════════════════════════════════════
//  Multi-Model Consensus Scoring
// ═══════════════════════════════════════════════════════════════════════════════

/**
 * Compute a consensus similarity score between query text and a target text
 * by running multiple algorithms and averaging their scores.
 *
 * @param {string} queryText
 * @param {string} targetText
 * @param {Object} [idf] - IDF corpus for TF-IDF scoring (optional)
 * @param {Array<string>} [algorithms] - List of algorithm names
 * @returns {{ score: number, details: Object }}
 */
function consensusScore(queryText, targetText, idf = null, algorithms = null) {
  const algs = algorithms || DEFAULT_SIMILARITY_ALGORITHMS;
  const results = {};
  let sum = 0;

  for (const alg of algs) {
    let s = 0;
    switch (alg) {
      case 'word_overlap':
        s = wordOverlapSimilarity(queryText, targetText);
        break;
      case 'ngram_jaccard':
        s = ngramJaccardSimilarity(queryText, targetText);
        break;
      case 'tfidf_cosine': {
        // If we have a corpus IDF, use it; otherwise compute per-pair
        if (idf) {
          const vecQ = computeTfIdf(queryText, idf);
          const vecT = computeTfIdf(targetText, idf);
          s = cosineSimilarity(vecQ, vecT);
        } else {
          // Per-pair fallback: treat each text as its own corpus
          const docs = [
            { termVector: computeTf(queryText) },
            { termVector: computeTf(targetText) },
          ];
          const pairIdf = computeIdf(docs);
          const vecQ = computeTfIdf(queryText, pairIdf);
          const vecT = computeTfIdf(targetText, pairIdf);
          s = cosineSimilarity(vecQ, vecT);
        }
        break;
      }
      default:
        break;
    }
    results[alg] = Math.round(s * 1000) / 1000;
    sum += s;
  }

  const avg = algs.length > 0 ? sum / algs.length : 0;
  return {
    score: Math.round(avg * 1000) / 1000,
    details: results,
  };
}

/**
 * Build a class-profile IDF corpus from a set of knowledge entries grouped by
 * vulnerability class.  Returns { idf, corpus } where corpus is an array of
 * entries with their termVectors.
 */
export function buildClassProfiles(entries) {
  // Group entries by class, build combined text per class
  const classTexts = {};
  for (const entry of entries) {
    const cls = entry.vulnerabilityClass || 'general';
    const text = `${entry.title || ''} ${entry.description || ''}`;
    if (!classTexts[cls]) classTexts[cls] = [];
    classTexts[cls].push(text);
  }

  // Create "documents" where each class is a pseudo-document (concatenated)
  const docs = [];
  for (const [cls, texts] of Object.entries(classTexts)) {
    docs.push({
      class: cls,
      combined: texts.join(' '),
      termVector: computeTf(texts.join(' ')),
    });
  }

  const idf = computeIdf(docs);

  // Build per-entry vectors
  const corpus = [];
  for (const entry of entries) {
    const text = `${entry.title || ''} ${entry.description || ''}`;
    corpus.push({
      ...entry,
      termVector: computeTfIdf(text, idf),
    });
  }

  return { idf, corpus, classProfiles: docs };
}

// ═══════════════════════════════════════════════════════════════════════════════
//  Regex-Based Classification (Fallback)
// ═══════════════════════════════════════════════════════════════════════════════

/**
 * Classify text into a vulnerability class using regex patterns.
 * This is the fallback when TF-IDF confidence is low.
 */
function classifyByRegex(text) {
  const lower = (text || '').toLowerCase();
  if (/\breentran|\bcallback\b|\bexternal call\b|\bre.?entran/i.test(lower)) return 'reentrancy';
  if (/\boracle\b|\bprice feed\b|\btwap\b|\bchainlink\b/i.test(lower)) return 'oracle';
  if (/\bflash\s*loan|\bflashloan/i.test(lower)) return 'flash_loan';
  if (/\baccess\b.*\bcontrol|\bpermission|\bauthorization\b|\bonlyowner\b|\bownable\b/i.test(lower)) return 'access_control';
  if (/\bgovernance\b|\bdao\b|\bproposal\b|\bvoting\b/i.test(lower)) return 'governance';
  if (/\barithmetic\b|\boverflow\b|\bunderflow\b|\bprecision\b|\brounding\b|\bint\b.*\bsafe/i.test(lower)) return 'arithmetic';
  if (/\bliquidat/i.test(lower)) return 'liquidation';
  if (/\bcross.?chain\b|\bbridge\b|\brelay\b|\bwormhole\b/i.test(lower)) return 'cross_chain';
  if (/\bsignature\b|\bnonce\b|\beip.?712\b|\becrecover\b/i.test(lower)) return 'signature';
  if (/\bdonat/i.test(lower)) return 'donation';
  if (/\bdepeg\b|\bpegb\b|\bstablecoin\b|\bpegged\b/i.test(lower)) return 'depeg';
  if (/\bfront.?run\b|\bmev\b|\bmempool\b|\bsandwich\b/i.test(lower)) return 'mev';
  if (/\bdos\b|\bgrief\b|\bgas\b.*\blimit|\bdenial\b/i.test(lower)) return 'dos';
  if (/\bupgrade\b|\bproxy\b|\bimplementation\b|\bdelegatecall\b/i.test(lower)) return 'upgrade';
  if (/\binitialization\b|\binit\b|\bconstructor\b|\buninitialized\b/i.test(lower)) return 'initialization';
  if (/\bbridge\b|\bswap\b.*\bcross/i.test(lower)) return 'bridge';
  return 'general';
}

// ═══════════════════════════════════════════════════════════════════════════════
//  Solodit API Integration
// ═══════════════════════════════════════════════════════════════════════════════

/**
 * Build a cache key from query + filters to avoid redundant Solodit calls.
 */
function soloditCacheKey(query, filters) {
  const parts = [query || ''];
  if (filters) {
    for (const [k, v] of Object.entries(filters).sort()) {
      if (v !== undefined && v !== null) parts.push(`${k}=${String(v)}`);
    }
  }
  return createHash('sha256').update(parts.join('|'), 'utf8').digest('hex').slice(0, 16);
}

/**
 * Check if a cached Solodit response exists and is still fresh.
 */
async function getSoloditCache(cacheKey) {
  const record = await prisma.agentSkill.findFirst({
    where: { slug: `kb-solodit-cache-${cacheKey}` },
    select: { content: true, updatedAt: true },
  });
  if (!record) return null;
  const age = Date.now() - new Date(record.updatedAt).getTime();
  if (age > SOLODIT_CACHE_TTL_MS) return null; // expired
  try {
    return JSON.parse(record.content);
  } catch {
    return null;
  }
}

/**
 * Store a Solodit response in the local cache.
 */
async function setSoloditCache(cacheKey, data) {
  const slug = `kb-solodit-cache-${cacheKey}`;
  const existing = await prisma.agentSkill.findUnique({ where: { slug } });
  if (existing) {
    await prisma.agentSkill.update({
      where: { slug },
      data: { content: JSON.stringify(data), description: 'Solodit API cache entry' },
    });
  } else {
    await prisma.agentSkill.create({
      data: {
        slug,
        name: `Solodit Cache ${cacheKey}`,
        description: 'Solodit API cache entry',
        content: JSON.stringify(data),
        sourceUrl: 'https://solodit.cyfrin.io',
      },
    });
  }
}

/**
 * Query the Cyfrin Solodit API for audit findings.  Falls through to local
 * cache when the API is unreachable.
 *
 * @param {string} query - Search query text
 * @param {Object} [filters] - { vulnClass, severity, limit }
 * @returns {Promise<Array<Object>>} Array of finding objects
 */
async function querySolodit(query, filters = {}) {
  const cacheKey = soloditCacheKey(query, filters);
  const cached = await getSoloditCache(cacheKey);
  if (cached) return cached;

  // Build URL
  const params = new URLSearchParams();
  if (query) params.set('q', query);
  if (filters.vulnClass) params.set('vulnerability_class', filters.vulnClass);
  if (filters.severity) params.set('severity', filters.severity);
  if (filters.limit) params.set('limit', String(Math.min(filters.limit, 100)));
  else params.set('limit', '20');

  // Solodit API has multiple possible endpoints; try primary first
  let results = [];
  let triedEndpoints = [];

  const endpoints = [
    `${SOLODIT_API_BASE}/findings?${params.toString()}`,
    `${SOLODIT_FALLBACK}?${params.toString()}`,
  ];

  for (const url of endpoints) {
    triedEndpoints.push(url);
    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 10000);
      const response = await fetch(url, {
        signal: controller.signal,
        headers: {
          Accept: 'application/json',
          'User-Agent': 'OpenKritt-PAH/1.0',
        },
      });
      clearTimeout(timeout);

      if (!response.ok) {
        continue;
      }

      const body = await response.json();

      // Handle different response shapes (array directly, or { findings, data, results })
      if (Array.isArray(body)) {
        results = body;
      } else if (body.findings && Array.isArray(body.findings)) {
        results = body.findings;
      } else if (body.data && Array.isArray(body.data)) {
        results = body.data;
      } else if (body.results && Array.isArray(body.results)) {
        results = body.results;
      } else if (body.items && Array.isArray(body.items)) {
        results = body.items;
      } else {
        // Try extracting the first array-valued key
        for (const val of Object.values(body)) {
          if (Array.isArray(val)) {
            results = val;
            break;
          }
        }
      }

      if (results.length > 0) break; // succeeded
    } catch {
      continue; // try next endpoint
    }
  }

  // Normalize results into our format
  const entries = (results || []).map((raw) => normalizeSoloditFinding(raw));

  // Cache (even empty, to avoid hammering the API)
  await setSoloditCache(cacheKey, entries);

  return entries;
}

/**
 * Normalize a raw Solodit finding into our standard entry format.
 */
function normalizeSoloditFinding(raw) {
  const title = raw.title
    || raw.name
    || raw.vulnerability_title
    || raw.description?.slice(0, 80)
    || 'Unknown Finding';

  const description = raw.description
    || raw.details
    || raw.remediation
    || raw.impact
    || '';

  const severity = (raw.severity || raw.risk || 'medium').toLowerCase();
  const vulnClass = (raw.vulnerability_class
    || raw.category
    || raw.type
    || raw.bug_type
    || 'general').toLowerCase().replace(/\s+/g, '_');

  const techniques = [];
  if (raw.techniques && Array.isArray(raw.techniques)) techniques.push(...raw.techniques);
  if (raw.attack_vector) techniques.push(raw.attack_vector);
  if (raw.exploit_method) techniques.push(raw.exploit_method);

  const affectedContracts = [];
  if (raw.contracts && Array.isArray(raw.contracts)) affectedContracts.push(...raw.contracts);
  if (raw.affected_contracts && Array.isArray(raw.affected_contracts)) affectedContracts.push(...raw.affected_contracts);
  if (raw.file) affectedContracts.push(raw.file);
  if (raw.file_path) affectedContracts.push(raw.file_path);
  if (raw.location) affectedContracts.push(raw.location);

  const state = (raw.state || raw.pah_state || 'runtime_confirmed').toLowerCase();
  const sourceUrl = raw.url || raw.source_url || raw.link || raw.reference || '';
  const sourceName = raw.source || raw.platform || raw.auditor || 'Solodit';

  return {
    title,
    description: description.slice(0, 2000),
    vulnClass,
    severity: SEVERITY_LEVELS.includes(severity) ? severity : 'medium',
    state,
    source: 'solodit',
    sourceUrl,
    sourceName,
    affectedContracts,
    techniques,
    rawSeverity: raw.severity || null,
    rawScore: raw.score || raw.cvss_score || null,
    tags: raw.tags || raw.labels || [],
    confidence: raw.confidence || null,
    soloditId: raw.id || raw._id || null,
  };
}

// ═══════════════════════════════════════════════════════════════════════════════
//  Knowledge Base CRUD (via AgentSkill with kb- prefix)
// ═══════════════════════════════════════════════════════════════════════════════

/**
 * Slugify a string for use as agent_skills.slug.
 */
function slugify(str) {
  return str
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 63);
}

/**
 * Build the kb slug for a knowledge entry.
 */
function kbSlug(title, vulnClass, idHint) {
  const base = slugify(`${KB_SLUG_PREFIX}${vulnClass}-${title}`);
  const hash = createHash('sha256')
    .update(`${title}|${vulnClass}|${idHint || Date.now()}`, 'utf8')
    .digest('hex')
    .slice(0, 8);
  return `${base}-${hash}`.slice(0, 128);
}

/**
 * Store a knowledge entry as an AgentSkill record.
 *
 * @param {Object} entry - { title, description, vulnClass, severity, state,
 *                          affectedContracts, techniques, sourceScanId, ... }
 * @returns {Promise<Object>} The stored entry
 */
async function storeKnowledgeEntry(entry) {
  const slug = kbSlug(entry.title, entry.vulnClass, entry.sourceScanId || entry.id);
  const text = `${entry.title || ''} ${entry.description || ''}`.trim();

  // Compute term vector for similarity matching
  const termVector = computeTf(text);

  const extras = {
    kind: 'knowledge_entry',
    vulnClass: entry.vulnClass || 'general',
    severity: entry.severity || 'medium',
    state: entry.state || 'candidate',
    affectedContracts: entry.affectedContracts || [],
    techniques: entry.techniques || [],
    sourceScanId: entry.sourceScanId ? String(entry.sourceScanId) : null,
    vulnerabilityId: entry.vulnerabilityId ? String(entry.vulnerabilityId) : null,
    source: entry.source || 'local',
    sourceUrl: entry.sourceUrl || '',
    sourceName: entry.sourceName || '',
    useCount: 0,
    termVector,
    patternSlug: entry.patternSlug || null,
    similarityAlgorithms: entry.similarityAlgorithms || undefined,
  };

  const content = JSON.stringify({
    title: entry.title || '',
    description: entry.description || '',
    text,
    termVector,
    metadata: {
      vulnClass: extras.vulnClass,
      severity: extras.severity,
      state: extras.state,
      affectedContracts: extras.affectedContracts,
      techniques: extras.techniques,
      source: extras.source,
    },
  });

  // Upsert: create or update if slug exists
  const existing = await prisma.agentSkill.findUnique({ where: { slug } });
  if (existing) {
    const existingExtras = typeof existing.content === 'string'
      ? extractExtrasFromContent(existing.content)
      : {};
    extras.useCount = (existingExtras.useCount || 0) + 1;

    const updated = await prisma.agentSkill.update({
      where: { slug },
      data: {
        content,
        description: text.slice(0, 200),
        sourceUrl: extras.sourceUrl || existing.sourceUrl,
      },
    });
    return { ...entry, slug, id: updated.id.toString(), useCount: extras.useCount };
  }

  const created = await prisma.agentSkill.create({
    data: {
      slug,
      name: entry.title || 'Untitled Finding',
      description: text.slice(0, 200),
      content,
      sourceUrl: extras.sourceUrl || null,
    },
  });

  return { ...entry, slug, id: created.id.toString(), useCount: 0 };
}

/**
 * Extract extras from a stored agent skill content JSON.
 */
function extractExtrasFromContent(content) {
  try {
    const parsed = JSON.parse(typeof content === 'string' ? content : JSON.stringify(content));
    return parsed.metadata || parsed;
  } catch {
    return {};
  }
}

/**
 * Parse a stored agent skill into a knowledge entry object.
 */
function parseSkillToEntry(skill) {
  let entry;
  try {
    entry = typeof skill.content === 'string' ? JSON.parse(skill.content) : skill.content;
  } catch {
    entry = { title: skill.name, description: skill.description, text: '' };
  }

  const meta = entry.metadata || {};
  const extras = extractExtrasFromContent(skill.content);

  return {
    id: skill.id.toString(),
    slug: skill.slug,
    title: entry.title || skill.name || '',
    description: entry.description || skill.description || entry.text || '',
    vulnClass: meta.vulnClass || extras.vulnClass || 'general',
    severity: meta.severity || extras.severity || 'medium',
    state: meta.state || extras.state || 'candidate',
    affectedContracts: meta.affectedContracts || extras.affectedContracts || [],
    techniques: meta.techniques || extras.techniques || [],
    source: meta.source || extras.source || 'local',
    sourceUrl: meta.sourceUrl || extras.sourceUrl || skill.sourceUrl || '',
    sourceName: meta.sourceName || extras.sourceName || '',
    useCount: extras.useCount || 0,
    termVector: entry.termVector || extras.termVector || {},
    patternSlug: extras.patternSlug || null,
    updatedAt: skill.updatedAt,
    insertedAt: skill.insertedAt,
  };
}

// ═══════════════════════════════════════════════════════════════════════════════
//  Skill Generation — Consumable Artifact for Next Scan
// ═══════════════════════════════════════════════════════════════════════════════

/**
 * Generate a consumable skill JSON artifact from a stored pattern.
 * The skill format is compatible with the Trail of Bits skills structure
 * and can be consumed by `pahNarrowWorkflows` or injected into scan config.
 *
 * @param {Object} pattern - { name, category, grepPatterns, prompts,
 *                             constraints, verification, ... }
 * @returns {Object} skillArtifact
 */
function generateSkillFromPattern(pattern) {
  const {
    name,
    category,
    grepPatterns = [],
    prompts = [],
    constraints = [],
    verification = [],
    expectedOutcomes = [],
    description = '',
    vulnClass = 'general',
  } = pattern;

  return {
    $schema: 'https://raw.githubusercontent.com/trailofbits/skills/main/schema.json',
    name: name || `${category}-${vulnClass}`,
    description: description || `Detection pattern for ${vulnClass} vulnerabilities via ${category}`,
    version: '1.0.0',
    kind: 'detection_pattern',
    metadata: {
      category,
      vulnClass,
      generatedBy: 'pah-cross-scan-learning',
      generatedAt: new Date().toISOString(),
    },
    prompt: {
      template: (prompts[0] || 'Review the code for {{vulnClass}} vulnerabilities.')
        + '\n\nFocus on the following patterns:\n'
        + grepPatterns.map((p) => `- ${p}`).join('\n'),
      constraints: constraints.length > 0
        ? constraints
        : ['Verify each finding with a runtime PoC.',
           'Document preconditions for exploitability.',
           'Flag any assumptions that deviate from production behavior.'],
      verifications: verification.length > 0
        ? verification
        : ['Confirm the vulnerability is reachable without admin privileges.',
           'Ensure the exploit path does not require vm.store or cheat codes.'],
    },
    grepPatterns: grepPatterns.map((p) => ({
      pattern: p,
      severity: 'high',
      confidence: 0.7,
    })),
    expectedOutcomes: expectedOutcomes.length > 0
      ? expectedOutcomes
      : ['Finding confirmed with runtime PoC',
         'Production path documented',
         'Severity rated and gated for reportability'],
    workflow: {
      required: true,
      stage: 'vulnerability_hunting',
      priority: category === 'critical' ? 1 : 2,
    },
  };
}

// ═══════════════════════════════════════════════════════════════════════════════
//  Exported Functions
// ═══════════════════════════════════════════════════════════════════════════════

/**
 * Index a finding into the knowledge base.
 *
 * Creates a `kb-` prefixed agent skill record with:
 *  - title, description, vulnClass, severity, state
 *  - affectedContracts, techniques
 *  - TF term vector for similarity matching
 *
 * @param {Object} finding - Vulnerability-like object with jsonAnswer, scanId,
 *                           pahState, rank, etc.
 * @returns {Promise<Object>} The created knowledge entry
 */
export async function indexFinding(finding) {
  const json = finding.jsonAnswer || {};
  const title = json.title || finding.title || '';
  const description = json.description || finding.description || '';
  const severity = (json.severity || 'medium').toLowerCase();
  const vulnClass = json.vulnClass
    || json.vulnerabilityClass
    || classifyFinding(title, description).className;

  const entry = {
    title: title.slice(0, 200),
    description: description.slice(0, 2000),
    vulnClass,
    severity: SEVERITY_LEVELS.includes(severity) ? severity : 'medium',
    state: finding.pahState || json.state || 'candidate',
    affectedContracts: json.affectedContracts || [],
    techniques: json.techniques || [],
    sourceScanId: finding.scanId,
    vulnerabilityId: finding.id,
    source: 'local',
    sourceUrl: '',
    sourceName: '',
  };

  return storeKnowledgeEntry(entry);
}

/**
 * Retrieve similar findings by semantic similarity.
 *
 * Primary: Queries the Solodit API for matching findings.
 * Secondary: Searches local AgentSkill kb- records.
 * Computes multi-algorithm consensus similarity scores.
 *
 * @param {string} query - Search text
 * @param {Object} [options] - { vulnClass, severity, state, limit, minSimilarity }
 * @returns {Promise<Array<Object>>} Scored results
 */
export async function retrieveSimilarFindings(query, options = {}) {
  const {
    vulnClass,
    severity,
    state,
    limit = 20,
    minSimilarity = 0.1,
  } = options;

  if (!query || typeof query !== 'string') return [];

  // ── Phase 1: Query Solodit API ────────────────────────────────────────────
  const soloditFilters = {};
  if (vulnClass) soloditFilters.vulnClass = vulnClass;
  if (severity) soloditFilters.severity = severity;
  soloditFilters.limit = Math.max(limit, 10);

  let soloditResults = [];
  try {
    soloditResults = await querySolodit(query, soloditFilters);
  } catch {
    // Solodit unavailable; fall through to local KB
  }

  // ── Phase 2: Query Local KB ───────────────────────────────────────────────
  const localFilter = { slug: { startsWith: KB_SLUG_PREFIX } };
  const allLocal = await prisma.agentSkill.findMany({
    where: localFilter,
    select: {
      id: true,
      slug: true,
      name: true,
      description: true,
      content: true,
      sourceUrl: true,
      updatedAt: true,
      insertedAt: true,
    },
    orderBy: [{ updatedAt: 'desc' }],
    take: 200,
  });

  let localEntries = allLocal.map(parseSkillToEntry);

  // Apply local filters
  if (vulnClass) localEntries = localEntries.filter((e) => e.vulnClass === vulnClass);
  if (severity) localEntries = localEntries.filter((e) => e.severity === severity);
  if (state) localEntries = localEntries.filter((e) => e.state === state);

  // ── Phase 3: Build IDF corpus from Solodit + local entries ────────────────
  const allTexts = [];

  for (const r of soloditResults) {
    allTexts.push({ termVector: computeTf(`${r.title} ${r.description}`) });
  }
  for (const e of localEntries) {
    allTexts.push({ termVector: computeTf(`${e.title} ${e.description}`) });
  }

  const corpusIdf = computeIdf(allTexts);

  // ── Phase 4: Score all results using consensus ────────────────────────────
  const scoredResults = [];

  for (const r of soloditResults) {
    const targetText = `${r.title} ${r.description}`;
    const consensus = consensusScore(query, targetText, corpusIdf);
    if (consensus.score >= minSimilarity) {
      scoredResults.push({
        ...r,
        similarity: consensus.score,
        similarityDetails: consensus.details,
        source: 'solodit',
      });
    }
  }

  for (const e of localEntries) {
    const targetText = `${e.title} ${e.description}`;
    const consensus = consensusScore(query, targetText, corpusIdf);
    if (consensus.score >= minSimilarity) {
      scoredResults.push({
        ...e,
        similarity: consensus.score,
        similarityDetails: consensus.details,
        source: 'local',
      });
    }
  }

  // Deduplicate by title similarity
  const seen = new Set();
  const deduped = [];
  for (const r of scoredResults.sort((a, b) => b.similarity - a.similarity)) {
    const key = slugify(r.title).slice(0, 40);
    if (!seen.has(key)) {
      seen.add(key);
      deduped.push(r);
    }
  }

  return deduped.slice(0, limit);
}

/**
 * Store a reusable detection pattern.
 *
 * Creates an AgentSkill record with a consumable skill JSON that can be
 * injected into the next scan's configuration.  Pattern includes:
 *  - name, category, grep/regex patterns, prompts, expected outcomes
 *  - Auto-generates a skill artifact (generateSkillFromPattern)
 *
 * @param {Object} pattern - { name, category, grepPatterns, prompts,
 *                             constraints, verification, expectedOutcomes,
 *                             description, vulnClass }
 * @returns {Promise<Object>} { pattern, skillArtifact, slug }
 */
export async function storeDetectionPattern(pattern) {
  const {
    name,
    category,
    grepPatterns = [],
    prompts = [],
    constraints = [],
    verification = [],
    expectedOutcomes = [],
    description = '',
    vulnClass = 'general',
  } = pattern;

  if (!name || !category) {
    return { error: 'name and category are required.' };
  }

  // Generate the consumable skill artifact
  const skillArtifact = generateSkillFromPattern(pattern);

  // Build the content including both the pattern metadata and the skill artifact
  const content = JSON.stringify({
    kind: 'detection_pattern',
    name,
    category,
    vulnClass,
    description,
    grepPatterns,
    prompts,
    constraints,
    verification,
    expectedOutcomes,
    skillArtifact,
    generatedAt: new Date().toISOString(),
  });

  const combinedText = `${name} ${description} ${vulnClass} ${grepPatterns.join(' ')} ${prompts.join(' ')}`;

  // Create the slug
  const slug = slugify(`${KB_SLUG_PREFIX}pattern-${category}-${name}`)
    + '-'
    + createHash('sha256').update(combinedText, 'utf8').digest('hex').slice(0, 8);

  const existing = await prisma.agentSkill.findUnique({ where: { slug } });
  if (existing) {
    const updated = await prisma.agentSkill.update({
      where: { slug },
      data: {
        name,
        description: description.slice(0, 200),
        content,
        sourceUrl: existing.sourceUrl,
      },
    });
    return {
      pattern: { name, category, vulnClass, grepPatterns, prompts },
      skillArtifact,
      slug,
      id: updated.id.toString(),
      created: false,
    };
  }

  const created = await prisma.agentSkill.create({
    data: {
      slug,
      name,
      description: description.slice(0, 200),
      content,
    },
  });

  return {
    pattern: { name, category, vulnClass, grepPatterns, prompts },
    skillArtifact,
    slug,
    id: created.id.toString(),
    created: true,
  };
}

/**
 * Get scan recommendations for a new scan configuration.
 *
 * Combines Solodit API results, local KB, model effectiveness, and
 * vulnerability trends to produce actionable scan recommendations.
 *
 * @param {Object} [scanOptions] - { repoFull, model, modelProvider }
 * @returns {Promise<Object>} { pastScans, pastFindings, modelEffectiveness,
 *                              vulnTrends, soloditRecommendations }
 */
export async function getScanRecommendations(scanOptions = {}) {
  const {
    repoFull,
    model,
    modelProvider,
  } = scanOptions;

  const recommendations = {
    pastScans: [],
    pastFindings: [],
    modelEffectiveness: [],
    vulnTrends: [],
    soloditRecommendations: [],
  };

  // ── 1. Past Scans for this repo ───────────────────────────────────────────
  if (repoFull) {
    const pastScans = await prisma.scan.findMany({
      where: {
        repoFull,
        status: { in: ['completed', 'stopped', 'failed'] },
      },
      orderBy: [{ updatedAt: 'desc' }],
      take: 5,
      select: {
        id: true,
        status: true,
        model: true,
        modelProvider: true,
        harness: true,
        config: true,
        extras: true,
      },
    });

    recommendations.pastScans = pastScans.map((s) => ({
      id: s.id.toString(),
      status: s.status,
      config: `${s.model || '?'}/${s.modelProvider || '?'}/${s.harness || '?'}`,
    }));

    // Extract findings from past scans
    if (pastScans.length > 0) {
      const scanIds = pastScans.map((s) => s.id);
      const pastFindings = await prisma.vulnerability.findMany({
        where: { scanId: { in: scanIds } },
        select: {
          id: true,
          jsonAnswer: true,
          pahState: true,
          rank: true,
        },
        orderBy: [{ rank: 'asc' }],
        take: 20,
      });

      recommendations.pastFindings = pastFindings.map((f) => {
        const json = f.jsonAnswer || {};
        return {
          id: f.id.toString(),
          title: json.title || '',
          description: (json.description || '').slice(0, 200),
          severity: json.severity || 'medium',
          vulnClass: json.vulnClass || json.vulnerabilityClass || 'general',
          state: f.pahState || json.state || 'candidate',
          rank: f.rank,
        };
      });
    }
  }

  // ── 2. Model Effectiveness ────────────────────────────────────────────────
  if (model) {
    const modelRuns = await prisma.scan.findMany({
      where: { model, ...(modelProvider ? { modelProvider } : {}), status: 'completed' },
      select: { id: true },
      take: 50,
    });

    if (modelRuns.length > 0) {
      const modelFindings = await prisma.vulnerability.findMany({
        where: { scanId: { in: modelRuns.map((s) => s.id) } },
        select: { pahState: true },
      });

      const promoted = modelFindings.filter(
        (f) => f.pahState && !['candidate', 'rejected'].includes(f.pahState)
      ).length;

      const pct = modelFindings.length > 0
        ? Math.round((promoted / modelFindings.length) * 100)
        : 0;

      recommendations.modelEffectiveness = [{
        model,
        runs: modelRuns.length,
        findings: modelFindings.length,
        promotedFindings: promoted,
        promotionRate: `${pct}%`,
      }];
    }
  }

  // ── 3. Vulnerability Trends from Local KB ─────────────────────────────────
  const kbSkills = await prisma.agentSkill.findMany({
    where: { slug: { startsWith: KB_SLUG_PREFIX } },
    select: {
      slug: true,
      name: true,
      content: true,
      updatedAt: true,
    },
    orderBy: [{ updatedAt: 'desc' }],
    take: 500,
  });

  const classCounts = {};
  const severityCounts = {};
  const stateCounts = {};
  let totalEntries = 0;

  for (const skill of kbSkills) {
    const entry = parseSkillToEntry(skill);
    // Only count knowledge_entry kinds
    try {
      const parsed = typeof skill.content === 'string'
        ? JSON.parse(skill.content)
        : skill.content;
      if (parsed.metadata?.kind === 'detection_pattern') continue;
    } catch {
      // fall through
    }

    totalEntries++;
    const cls = entry.vulnClass || 'general';
    classCounts[cls] = (classCounts[cls] || 0) + 1;
    severityCounts[entry.severity] = (severityCounts[entry.severity] || 0) + 1;
    stateCounts[entry.state] = (stateCounts[entry.state] || 0) + 1;
  }

  recommendations.vulnTrends = {
    totalEntries,
    topClasses: Object.entries(classCounts)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 10)
      .map(([cls, count]) => ({ class: cls, count, percentage: totalEntries > 0 ? Math.round((count / totalEntries) * 100) : 0 })),
    severityDistribution: severityCounts,
    stateDistribution: stateCounts,
  };

  // ── 4. Solodit recommendations based on top classes ───────────────────────
  const topClassNames = recommendations.vulnTrends.topClasses.slice(0, 3).map((c) => c.class);
  if (topClassNames.length > 0) {
    try {
      const soloditPromises = topClassNames.map((cls) =>
        querySolodit(cls, { vulnClass: cls, limit: 5 })
          .catch(() => [])
      );
      const soloditResults = await Promise.all(soloditPromises);
      recommendations.soloditRecommendations = soloditResults.flat().slice(0, 20);
    } catch {
      // Solodit unavailable
    }
  }

  return recommendations;
}

/**
 * Full knowledge base statistics.
 *
 * @returns {Promise<Object>} { totalEntries, uniqueClasses, classDistribution,
 *   stateDistribution, severityDistribution, mostEffectivePatterns,
 *   recentSoloditFindings }
 */
export async function getLearningSummary() {
  const kbSkills = await prisma.agentSkill.findMany({
    where: { slug: { startsWith: KB_SLUG_PREFIX } },
    select: {
      slug: true,
      name: true,
      description: true,
      content: true,
      sourceUrl: true,
      updatedAt: true,
      insertedAt: true,
    },
    orderBy: [{ updatedAt: 'desc' }],
    take: 1000,
  });

  const entries = kbSkills.map(parseSkillToEntry);

  // Separate knowledge entries from patterns
  const knowledgeEntries = [];
  const patterns = [];

  for (const e of entries) {
    try {
      const parsed = typeof e.content === 'string'
        ? JSON.parse(kbSkills.find((s) => s.slug === e.slug)?.content || '{}')
        : e.content;

      if (parsed?.kind === 'detection_pattern' || e.slug?.includes('-pattern-')) {
        patterns.push(e);
      } else {
        knowledgeEntries.push(e);
      }
    } catch {
      knowledgeEntries.push(e);
    }
  }

  // Class distribution
  const classDist = {};
  for (const e of knowledgeEntries) {
    const cls = e.vulnClass || 'unknown';
    classDist[cls] = (classDist[cls] || 0) + 1;
  }

  // Severity distribution
  const severityDist = {};
  for (const e of knowledgeEntries) {
    const sev = e.severity || 'unknown';
    severityDist[sev] = (severityDist[sev] || 0) + 1;
  }

  // State distribution
  const stateDist = {};
  for (const e of knowledgeEntries) {
    const st = e.state || 'unknown';
    stateDist[st] = (stateDist[st] || 0) + 1;
  }

  // Most effective patterns (by useCount)
  const sortedPatterns = patterns
    .filter((p) => (p.useCount || 0) > 0)
    .sort((a, b) => (b.useCount || 0) - (a.useCount || 0))
    .slice(0, 10)
    .map((p) => ({
      name: p.title || p.name || 'Unnamed Pattern',
      vulnClass: p.vulnClass || 'general',
      useCount: p.useCount || 0,
      slug: p.slug,
    }));

  // Most commonly indexed finding classes
  const topClasses = Object.entries(classDist)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 15)
    .map(([cls, count]) => ({
      class: cls,
      count,
      percentage: knowledgeEntries.length > 0
        ? Math.round((count / knowledgeEntries.length) * 100)
        : 0,
    }));

  // Recent Solodit findings (check cache entries)
  let recentSolodit = [];
  try {
    const soloditCacheSkills = kbSkills.filter(
      (s) => s.slug.startsWith('kb-solodit-cache-')
    );
    const latestCache = soloditCacheSkills.sort(
      (a, b) => new Date(b.updatedAt).getTime() - new Date(a.updatedAt).getTime()
    )[0];

    if (latestCache) {
      try {
        const parsed = JSON.parse(
          typeof latestCache.content === 'string'
            ? latestCache.content
            : JSON.stringify(latestCache.content)
        );
        if (Array.isArray(parsed)) {
          recentSolodit = parsed.slice(0, 10);
        }
      } catch {
        // ignore
      }
    }
  } catch {
    // ignore
  }

  return {
    totalEntries: knowledgeEntries.length,
    totalPatterns: patterns.length,
    uniqueClasses: new Set(knowledgeEntries.map((e) => e.vulnClass)).size,
    classDistribution: classDist,
    severityDistribution: severityDist,
    stateDistribution: stateDist,
    topClasses,
    mostEffectivePatterns: sortedPatterns,
    recentSoloditFindings: recentSolodit,
    lastUpdated: kbSkills.length > 0
      ? new Date(Math.max(...kbSkills.map((s) => new Date(s.updatedAt).getTime()))).toISOString()
      : null,
  };
}

/**
 * ML-light classification using TF-IDF term vector comparison against known
 * class profiles.  Falls back to regex classification when confidence < 0.3.
 *
 * @param {string} title - Finding title
 * @param {string} description - Finding description
 * @returns {{ className: string, confidence: number, method: string }}
 */
export function classifyFinding(title, description) {
  const text = `${title || ''} ${description || ''}`.trim();

  if (!text) {
    return { className: 'general', confidence: 0, method: 'empty_input' };
  }

  // ── Load class profiles from local KB ────────────────────────────────────
  // (synchronous version: we build profiles from what we can derive from the
  //  available knowledge, or fall back to regex if there's nothing)
  //
  // This is called synchronously from indexFinding, so we cannot await DB.
  // We use the regex fallback primarily and augment with TF-IDF if we have
  // previously computed class profile data passed in, or keep this sync.

  // Build class profile texts from the built-in class definitions
  const classProfileTexts = {
    reentrancy: 'reentrancy reentrant callback external call re-entrancy swap back恶意 recursive call',
    oracle: 'oracle price feed twap chainlink oracle manipulation price manipulation stale price',
    flash_loan: 'flash loan flashloan flash loan attack flash mint',
    access_control: 'access control permission authorization onlyowner ownable role privilege admin',
    governance: 'governance dao proposal voting timelock execute proposal malicious proposal',
    arithmetic: 'arithmetic overflow underflow precision rounding int safe uint integer division truncation',
    liquidation: 'liquidation liquidate seize collateral debt undercollateralized',
    cross_chain: 'cross chain cross-chain bridge relay wormhole layerzero hyperlane',
    bridge: 'bridge swap cross-chain bridging bridging asset transfer',
    signature: 'signature nonce eip-712 ecrecover signature replay signature validation',
    donation: 'donation donate griefing unwanted token forced transfer',
    depeg: 'depeg peg depeg stablecoin pegged stablecoin de-pegging',
    mev: 'frontrun front-run mev mempool sandwich priority order manipulation',
    dos: 'dos denial of service grief gas griefing block stuffing',
    upgrade: 'upgrade proxy implementation delegatecall upgradeable proxy storage collision',
    initialization: 'initialization init constructor uninitialized initialize proxy init frontrun',
    general: 'vulnerability bug security flaw issue problem error',
  };

  // Compute query term vector
  const queryTokens = tokenize(text);
  if (queryTokens.length === 0) {
    return { className: 'general', confidence: 0, method: 'no_tokens' };
  }

  // Score against each class profile
  const scores = {};
  for (const [cls, profileText] of Object.entries(classProfileTexts)) {
    const overlap = wordOverlapSimilarity(text, profileText);
    const jaccard = ngramJaccardSimilarity(text, profileText, 3);

    // TF-IDF: per-pair computation since we're doing single-document comparison
    const docs = [
      { termVector: computeTf(text) },
      { termVector: computeTf(profileText) },
    ];
    const pairIdf = computeIdf(docs);
    const vecQ = computeTfIdf(text, pairIdf);
    const vecT = computeTfIdf(profileText, pairIdf);
    const cosine = cosineSimilarity(vecQ, vecT);

    // Weighted average: TF-IDF cosine is the strongest signal
    scores[cls] = cosine * 0.5 + jaccard * 0.3 + overlap * 0.2;
  }

  // Find the best-matching class
  let bestClass = 'general';
  let bestScore = 0;
  for (const [cls, score] of Object.entries(scores)) {
    if (score > bestScore) {
      bestScore = score;
      bestClass = cls;
    }
  }

  // If confidence is high enough, use TF-IDF result
  if (bestScore >= 0.3) {
    return {
      className: bestClass,
      confidence: Math.round(bestScore * 100) / 100,
      method: 'tfidf_consensus',
    };
  }

  // Fallback: regex classification
  const regexClass = classifyByRegex(text);
  const regexConfidence = regexClass !== 'general' ? 0.35 : 0.1;

  // If regex gives a specific class, use it with baseline confidence
  if (regexClass !== 'general') {
    return {
      className: regexClass,
      confidence: Math.max(regexConfidence, bestScore),
      method: 'regex_fallback',
    };
  }

  // Last resort: return best TF-IDF result with low confidence
  return {
    className: bestClass,
    confidence: Math.round(bestScore * 100) / 100,
    method: 'tfidf_consensus',
  };
}

// ═══════════════════════════════════════════════════════════════════════════════
//  Internal helpers (also exported for testing)
// ═══════════════════════════════════════════════════════════════════════════════

export {
  tokenize,
  computeTf,
  computeIdf,
  computeTfIdf,
  cosineSimilarity,
  wordOverlapSimilarity,
  ngramJaccardSimilarity,
  consensusScore,
  querySolodit,
  generateSkillFromPattern,
  storeKnowledgeEntry,
  classifyByRegex,
  slugify,
  kbSlug,
};

// ── Constants export ─────────────────────────────────────────────────────────

export const KNOWLEDGE_CATEGORIES = Object.freeze([
  'finding_pattern',
  'detection_technique',
  'exploit_method',
  'false_positive',
  'workflow_config',
  'prompt_technique',
  'subagent_performance',
  'chain_pattern',
  'production_path',
]);

export const VULN_CLASSES_LIST = VULN_CLASSES;
export const SEVERITY_LIST = SEVERITY_LEVELS;
export const STATE_LIST = STATE_VALUES;
