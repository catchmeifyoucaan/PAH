// Scope policy for live web targets: default-deny host triage plus the limits
// the egress proxy enforces. Mirrors engine/open_kritt_engine/web_scope.py, so
// keep the accepted values in sync.
import { normalizeDomain, normalizeWebTargetUrl } from './constants.js';

export const SCOPE_STATES = ['attackable', 'visit_only', 'auth_only', 'blocked'];
export const SCOPE_MODES = ['standard', 'permissive'];
export const SCOPE_HOST_SOURCES = ['root', 'uploaded', 'discovered', 'manual'];

export const DEFAULT_SCOPE_POLICY = Object.freeze({
  mode: 'standard',
  default_state: 'blocked',
  hosts: [],
  protected_urls: [],
  rate_limit_rps: 5,
  max_recon_pages: 250,
  max_total_requests: null,
  max_duration_seconds: null,
  goals: [],
  allow_private: false,
  allow_destructive: false,
});

function clampNumber(value, name, minimum, maximum, errors) {
  if (value === undefined || value === null || value === '') return undefined;
  const number = typeof value === 'number' ? value : Number(String(value).trim());
  if (!Number.isFinite(number) || number < minimum || number > maximum) {
    errors.push({
      field: name,
      message: `${name} must be a number between ${minimum} and ${maximum}.`,
    });
    return undefined;
  }
  return number;
}

function booleanValue(value, name, errors) {
  if (value === undefined || value === null) return undefined;
  if (typeof value !== 'boolean') {
    errors.push({ field: name, message: `${name} must be true or false.` });
    return undefined;
  }
  return value;
}

export function normalizeScopeHost(value) {
  const raw = String(value ?? '')
    .trim()
    .toLowerCase();
  if (!raw) return null;
  if (raw.startsWith('*.')) {
    const domain = normalizeDomain(raw.slice(2));
    return domain ? `*.${domain}` : null;
  }
  return normalizeDomain(raw);
}

// Normalize a stored or submitted scope policy. `entries` seeds the allowlist
// for targets the operator gave us; everything discovered later starts blocked.
export function normalizeScopePolicy(input, { entries = [], startUrls = [] } = {}) {
  const body = input && typeof input === 'object' && !Array.isArray(input) ? input : {};
  const errors = [];
  const mode = body.mode === undefined ? DEFAULT_SCOPE_POLICY.mode : String(body.mode).trim();
  if (!SCOPE_MODES.includes(mode)) {
    errors.push({ field: 'mode', message: `Scope mode must be one of: ${SCOPE_MODES.join(', ')}.` });
  }

  const derived = [];
  for (const entry of Array.isArray(entries) ? entries : []) {
    const host = normalizeScopeHost(entry);
    if (host && !derived.includes(host)) derived.push(host);
  }
  for (const url of Array.isArray(startUrls) ? startUrls : []) {
    const normalized = normalizeWebTargetUrl(url);
    if (!normalized) continue;
    const host = normalizeScopeHost(new URL(normalized).hostname);
    if (host && !derived.includes(host)) derived.push(host);
  }

  const hosts = [];
  const seenHosts = new Set();
  const submittedHosts = Array.isArray(body.hosts) ? body.hosts : [];
  const addHost = (value, state, source) => {
    const host = normalizeScopeHost(value);
    if (!host) {
      errors.push({ field: 'hosts', message: `Invalid scope host: ${value}.` });
      return;
    }
    if (!SCOPE_STATES.includes(state)) {
      errors.push({ field: 'hosts', message: `Scope state for ${host} must be one of: ${SCOPE_STATES.join(', ')}.` });
      return;
    }
    if (!SCOPE_HOST_SOURCES.includes(source)) source = 'manual';
    // Last entry wins, which lets an operator explicitly block a seeded host.
    if (seenHosts.has(host)) {
      const existing = hosts.find((item) => item.value === host);
      existing.state = state;
      if (source !== 'uploaded') existing.source = source;
      return;
    }
    seenHosts.add(host);
    hosts.push({ value: host, state, source });
  };

  for (const item of submittedHosts) {
    if (typeof item === 'string') addHost(item, 'attackable', 'manual');
    else if (item && typeof item === 'object')
      addHost(item.value ?? item.host, item.state ?? 'attackable', item.source);
  }
  if (!submittedHosts.length) {
    for (const host of derived) addHost(host, 'attackable', 'uploaded');
  }

  const protectedUrls = [];
  const submittedProtected = Array.isArray(body.protected_urls ?? body.protectedUrls)
    ? (body.protected_urls ?? body.protectedUrls)
    : [];
  for (const raw of submittedProtected) {
    const url = normalizeWebTargetUrl(raw);
    if (!url) {
      errors.push({ field: 'protected_urls', message: `Invalid protected URL: ${raw}.` });
      continue;
    }
    if (!protectedUrls.includes(url)) protectedUrls.push(url);
  }

  const rateLimit = clampNumber(body.rate_limit_rps ?? body.rateLimitRps, 'rate_limit_rps', 0.1, 50, errors);
  const reconPages = clampNumber(body.max_recon_pages ?? body.maxReconPages, 'max_recon_pages', 10, 5000, errors);
  if (reconPages !== undefined && !Number.isInteger(reconPages)) {
    errors.push({ field: 'max_recon_pages', message: 'max_recon_pages must be a whole number.' });
  }
  const requestBudget = clampNumber(
    body.max_total_requests ?? body.maxTotalRequests,
    'max_total_requests',
    1,
    10_000_000,
    errors
  );
  if (requestBudget !== undefined && !Number.isInteger(requestBudget)) {
    errors.push({ field: 'max_total_requests', message: 'max_total_requests must be a whole number.' });
  }
  const duration = clampNumber(
    body.max_duration_seconds ?? body.maxDurationSeconds,
    'max_duration_seconds',
    60,
    2_592_000,
    errors
  );
  if (duration !== undefined && !Number.isInteger(duration)) {
    errors.push({ field: 'max_duration_seconds', message: 'max_duration_seconds must be a whole number.' });
  }
  const rawGoals = body.goals ?? body.web_goals ?? body.webGoals;
  const goals = (Array.isArray(rawGoals) ? rawGoals : typeof rawGoals === 'string' ? rawGoals.split(/\r?\n/) : [])
    .map((value) =>
      String(value ?? '')
        .trim()
        .slice(0, 500)
    )
    .filter(Boolean)
    .filter((value, index, all) => all.indexOf(value) === index)
    .slice(0, 20);
  if (Array.isArray(rawGoals) && rawGoals.length > 20) {
    errors.push({ field: 'goals', message: 'Provide at most 20 scan goals.' });
  }
  const allowPrivate = booleanValue(body.allow_private ?? body.allowPrivate, 'allow_private', errors);
  const allowDestructive = booleanValue(body.allow_destructive ?? body.allowDestructive, 'allow_destructive', errors);

  const policy = {
    mode,
    default_state: 'blocked',
    hosts,
    protected_urls: protectedUrls,
    rate_limit_rps: rateLimit ?? DEFAULT_SCOPE_POLICY.rate_limit_rps,
    max_recon_pages:
      reconPages !== undefined && Number.isInteger(reconPages) ? reconPages : DEFAULT_SCOPE_POLICY.max_recon_pages,
    max_total_requests: requestBudget !== undefined && Number.isInteger(requestBudget) ? requestBudget : null,
    max_duration_seconds: duration !== undefined && Number.isInteger(duration) ? duration : null,
    goals,
    allow_private: allowPrivate ?? DEFAULT_SCOPE_POLICY.allow_private,
    allow_destructive: (allowDestructive ?? DEFAULT_SCOPE_POLICY.allow_destructive) || mode === 'permissive',
  };
  return { policy, errors };
}

export function scopeHostState(policy, host) {
  const value = normalizeScopeHost(host);
  if (!value) return 'blocked';
  const hosts = Array.isArray(policy?.hosts) ? policy.hosts : [];
  const exact = hosts.find((item) => item.value === value);
  if (exact) return exact.state;
  let wildcard = null;
  for (const item of hosts) {
    if (!item.value.startsWith('*.') || !value.endsWith(item.value.slice(1))) continue;
    if (!wildcard || item.value.length >= wildcard.value.length) wildcard = item;
  }
  return wildcard ? wildcard.state : 'blocked';
}

// Protected URLs keep their path, unlike host entries, so they are matched as
// exact or path-prefix rules after normalization.
export function isProtectedUrl(policy, url) {
  const normalized = normalizeWebTargetUrl(url);
  if (!normalized) return false;
  for (const protectedUrl of policy?.protected_urls ?? []) {
    if (normalized === protectedUrl) return true;
    if (normalized.startsWith(protectedUrl.endsWith('/') ? protectedUrl : `${protectedUrl}/`)) return true;
  }
  return false;
}

export function scopeSummary(policy) {
  const hosts = Array.isArray(policy?.hosts) ? policy.hosts : [];
  const counts = { attackable: 0, visit_only: 0, auth_only: 0, blocked: 0 };
  for (const host of hosts) counts[host.state] = (counts[host.state] ?? 0) + 1;
  return {
    mode: policy?.mode ?? DEFAULT_SCOPE_POLICY.mode,
    default_state: 'blocked',
    hosts: hosts.length,
    attackable: counts.attackable,
    visit_only: counts.visit_only,
    auth_only: counts.auth_only,
    blocked: counts.blocked,
    protected_urls: Array.isArray(policy?.protected_urls) ? policy.protected_urls.length : 0,
    rate_limit_rps: policy?.rate_limit_rps ?? DEFAULT_SCOPE_POLICY.rate_limit_rps,
    max_recon_pages: policy?.max_recon_pages ?? DEFAULT_SCOPE_POLICY.max_recon_pages,
    max_total_requests: Number.isInteger(policy?.max_total_requests) ? policy.max_total_requests : null,
    max_duration_seconds: Number.isInteger(policy?.max_duration_seconds) ? policy.max_duration_seconds : null,
    goals: Array.isArray(policy?.goals) ? policy.goals.length : 0,
    allow_private: policy?.allow_private ?? false,
    allow_destructive: policy?.allow_destructive ?? false,
  };
}
