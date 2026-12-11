// DNS preflight for live web targets. This sends no HTTP traffic: it resolves
// each host and applies the same private/metadata blocklist the egress proxy
// enforces, so an operator learns that a target is unreachable or points at
// internal infrastructure before a scan is created.
import dns from 'node:dns/promises';
import net from 'node:net';
import { normalizeDomain, normalizeWebTargetUrl } from './constants.js';

// Hostnames that must never be resolved through a proxy as if they were targets.
export const METADATA_HOSTNAMES = new Set([
  'metadata.google.internal',
  'metadata.goog',
  'instance-data',
]);

const IPV4_BLOCKED = [
  ['0.0.0.0', 8], // "this network"
  ['10.0.0.0', 8], // RFC1918
  ['100.64.0.0', 10], // CGNAT
  ['127.0.0.0', 8], // loopback
  ['169.254.0.0', 16], // link-local, includes 169.254.169.254 metadata
  ['172.16.0.0', 12], // RFC1918
  ['192.0.0.0', 24], // IETF protocol assignments
  ['192.0.2.0', 24], // TEST-NET-1
  ['192.168.0.0', 16], // RFC1918
  ['198.18.0.0', 15], // benchmarking
  ['198.51.100.0', 24], // TEST-NET-2
  ['203.0.113.0', 24], // TEST-NET-3
  ['224.0.0.0', 4], // multicast
  ['240.0.0.0', 4], // reserved, includes 255.255.255.255
];

function ipv4ToInt(address) {
  const parts = address.split('.').map(Number);
  if (parts.length !== 4 || parts.some((part) => !Number.isInteger(part) || part < 0 || part > 255)) return null;
  return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
}

export function isPrivateAddress(address) {
  const value = String(address ?? '')
    .trim()
    .replace(/^\[|\]$/g, '');
  const family = net.isIP(value);
  if (family === 4) {
    const numeric = ipv4ToInt(value);
    if (numeric === null) return true;
    return IPV4_BLOCKED.some(([network, bits]) => {
      const base = ipv4ToInt(network);
      const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
      return (numeric & mask) === (base & mask);
    });
  }
  if (family === 6) {
    const lower = value.toLowerCase();
    if (lower === '::' || lower === '::1') return true;
    // IPv4-mapped (::ffff:a.b.c.d) follows the IPv4 rules.
    const mapped = lower.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
    if (mapped) return isPrivateAddress(mapped[1]);
    if (lower.startsWith('fc') || lower.startsWith('fd')) return true; // unique local
    if (lower.startsWith('fe8') || lower.startsWith('fe9') || lower.startsWith('fea') || lower.startsWith('feb')) {
      return true; // link-local
    }
    if (lower.startsWith('ff')) return true; // multicast
    if (lower.startsWith('64:ff9b:')) return true; // NAT64
    if (lower.startsWith('2001:db8')) return true; // documentation
    return false;
  }
  // Not an IP literal: callers treat this as unresolvable, never public.
  return true;
}

async function defaultResolve(host) {
  const records = await dns.lookup(host, { all: true, verbatim: true });
  return records.map((record) => record.address);
}

export function hostFromUrl(url) {
  const normalized = normalizeWebTargetUrl(url);
  if (!normalized) return null;
  const parsed = new URL(normalized);
  return {
    host: parsed.hostname.toLowerCase(),
    scheme: parsed.protocol.replace(':', ''),
    port: parsed.port ? Number(parsed.port) : parsed.protocol === 'https:' ? 443 : 80,
  };
}

function targetHosts({ kind, entries = [], startUrls = [] }) {
  const hosts = new Map();
  const add = (host, scheme, port) => {
    const value = normalizeDomain(host);
    if (!value) return;
    const key = `${value}:${port ?? ''}`;
    if (!hosts.has(key)) hosts.set(key, { host: value.replace(/^\*\./, ''), scheme, port });
  };
  for (const url of startUrls) {
    const parsed = hostFromUrl(url);
    if (parsed) add(parsed.host, parsed.scheme, parsed.port);
  }
  for (const entry of entries) {
    const parsed = hostFromUrl(entry);
    if (parsed) add(parsed.host, parsed.scheme, parsed.port);
    else add(entry, kind === 'domain_list' || kind === 'domain' ? 'https' : 'https', 443);
  }
  return [...hosts.values()];
}

// Returns per-host reachability plus a default-deny scope policy seeded with
// the hosts that resolved to public addresses.
export async function preflightWebTarget(
  target,
  { allowPrivate = false, resolveHost = defaultResolve, timeoutMs = 5_000 } = {}
) {
  const kind = target?.kind || 'web_app';
  const entries = Array.isArray(target?.entries) ? target.entries : [];
  const startUrls = Array.isArray(target?.startUrls ?? target?.start_urls)
    ? (target?.startUrls ?? target?.start_urls)
    : [];
  const hosts = targetHosts({ kind, entries, startUrls });
  const warnings = [];
  if (!hosts.length) {
    return { targets: [], reachable: false, suggestedScope: null, warnings: ['No valid host to check.'] };
  }

  const results = [];
  for (const item of hosts) {
    const metadata = METADATA_HOSTNAMES.has(item.host);
    let addresses = [];
    let error = null;
    if (!metadata) {
      try {
        addresses = await Promise.race([
          resolveHost(item.host),
          new Promise((_resolve, reject) => setTimeout(() => reject(new Error('DNS lookup timed out.')), timeoutMs)),
        ]);
      } catch (exc) {
        error = exc?.code === 'ENOTFOUND' || exc?.code === 'ENODATA' ? 'Host did not resolve.' : String(exc?.message ?? exc);
      }
    }
    const uniqueAddresses = [...new Set((addresses ?? []).map(String))];
    const privateAddresses = uniqueAddresses.filter(isPrivateAddress);
    const blocked = metadata || (!allowPrivate && privateAddresses.length > 0);
    let reason = null;
    if (metadata) reason = 'Cloud metadata endpoints are never in scope.';
    else if (blocked) reason = `Resolves to a private or reserved address: ${privateAddresses.join(', ')}.`;
    else if (error) reason = error;
    results.push({
      host: item.host,
      scheme: item.scheme ?? 'https',
      port: item.port ?? 443,
      addresses: uniqueAddresses,
      state: blocked ? 'blocked' : 'attackable',
      reachable: !error && uniqueAddresses.length > 0,
      blocked,
      reason,
    });
  }

  const unreachable = results.filter((item) => !item.reachable && !item.blocked);
  if (unreachable.length) {
    warnings.push(`${unreachable.length} host(s) did not resolve; the scan may find nothing there.`);
  }
  const blockedHosts = results.filter((item) => item.blocked);
  if (blockedHosts.length) {
    warnings.push(`${blockedHosts.length} host(s) are blocked by the private-address policy.`);
  }

  const suggestedScope = {
    mode: 'standard',
    default_state: 'blocked',
    hosts: results.map((item) => ({
      value: item.host,
      state: item.state,
      source: 'uploaded',
    })),
    protected_urls: [],
    rate_limit_rps: 5,
    allow_private: allowPrivate,
    allow_destructive: false,
  };
  return {
    targets: results,
    reachable: results.some((item) => item.reachable && !item.blocked),
    suggestedScope,
    warnings,
  };
}
