import { Router } from 'express';
import { WEB_TARGET_KINDS, normalizeDomainList, normalizeWebTargetUrl } from '../lib/constants.js';
import { preflightWebTarget } from '../lib/preflight.js';
import { ValidationError } from '../lib/validation.js';

const router = Router();

// POST /api/targets/preflight — resolve live-target hosts and suggest a scope.
// Sends no HTTP requests; the engine's egress proxy enforces the same blocklist.
router.post('/preflight', async (req, res, next) => {
  try {
    const body = req.body ?? {};
    const kind = String(body.target_kind ?? body.targetKind ?? 'web_app').trim();
    if (!WEB_TARGET_KINDS.includes(kind)) {
      throw new ValidationError([
        { field: 'target_kind', message: `Target kind must be one of: ${WEB_TARGET_KINDS.join(', ')}.` },
      ]);
    }
    const allowPrivate = body.allow_private ?? body.allowPrivate ?? false;
    if (typeof allowPrivate !== 'boolean') {
      throw new ValidationError([{ field: 'allow_private', message: 'allow_private must be true or false.' }]);
    }

    let entries = [];
    let startUrls = [];
    if (kind === 'web_app') {
      const url = normalizeWebTargetUrl(body.target_url ?? body.targetUrl);
      if (!url) {
        throw new ValidationError([
          { field: 'target_url', message: 'Enter a valid http(s) URL, e.g. https://app.example.com.' },
        ]);
      }
      startUrls = [url];
    } else if (kind === 'domain') {
      const parsed = normalizeDomainList(body.target_domain ?? body.targetDomain);
      if (parsed.entries.length !== 1 || parsed.invalid.length) {
        throw new ValidationError([{ field: 'target_domain', message: 'Enter a valid domain, e.g. example.com.' }]);
      }
      entries = parsed.entries.slice(0, 1);
    } else {
      const parsed = normalizeDomainList(body.target_domains ?? body.targetDomains);
      const errors = [];
      if (parsed.overflow) errors.push({ field: 'target_domains', message: 'A domain list may contain at most 200 entries.' });
      if (parsed.invalid.length) errors.push({ field: 'target_domains', message: 'Remove invalid entries from the domain list.' });
      if (!parsed.entries.length) {
        errors.push({ field: 'target_domains', message: 'Enter at least one valid domain, one per line.' });
      }
      if (errors.length) throw new ValidationError(errors);
      entries = parsed.entries;
    }

    const result = await preflightWebTarget({ kind, entries, startUrls }, { allowPrivate });
    res.json({ kind, targetSpec: { kind, entries, start_urls: startUrls }, ...result });
  } catch (e) {
    next(e);
  }
});

export default router;
