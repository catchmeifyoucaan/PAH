-- Phase 1 for live web targets: the frozen scope policy, the host triage table
-- and the discovered HTTP surface. Additive and idempotent; repository scans
-- leave scope_policy null and never write these tables.

ALTER TABLE public.scans
    ADD COLUMN IF NOT EXISTS scope_policy jsonb;

COMMENT ON COLUMN public.scans.scope_policy IS
    'Live-target scope: { mode, default_state, hosts:[{value,state,source}], protected_urls, rate_limit_rps, allow_private, allow_destructive }';

CREATE TABLE IF NOT EXISTS public.scan_targets (
    id bigserial PRIMARY KEY,
    scan_id bigint NOT NULL REFERENCES public.scans (id) ON DELETE CASCADE,
    value text NOT NULL,
    state text NOT NULL DEFAULT 'candidate',
    source text NOT NULL DEFAULT 'uploaded',
    scheme text,
    port integer,
    tech jsonb,
    first_seen timestamptz NOT NULL DEFAULT now(),
    last_seen timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT scan_targets_scan_id_value_key UNIQUE (scan_id, value)
);

COMMENT ON TABLE public.scan_targets IS
    'One row per host in a live scan scope; anything unlisted is blocked by default.';
COMMENT ON COLUMN public.scan_targets.state IS
    'candidate | attackable | visit_only | blocked';
COMMENT ON COLUMN public.scan_targets.source IS
    'root | uploaded | discovered | manual';

CREATE INDEX IF NOT EXISTS scan_targets_scan_state_idx ON public.scan_targets (scan_id, state);

CREATE TABLE IF NOT EXISTS public.http_endpoints (
    id bigserial PRIMARY KEY,
    scan_id bigint NOT NULL REFERENCES public.scans (id) ON DELETE CASCADE,
    target_id bigint NOT NULL REFERENCES public.scan_targets (id) ON DELETE CASCADE,
    method text NOT NULL,
    url text NOT NULL,
    path text NOT NULL,
    params jsonb NOT NULL DEFAULT '[]'::jsonb,
    auth_required boolean,
    content_type text,
    source text NOT NULL DEFAULT 'recon',
    risk_hints jsonb NOT NULL DEFAULT '[]'::jsonb,
    first_seen timestamptz NOT NULL DEFAULT now(),
    last_seen timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT http_endpoints_scan_target_method_url_key UNIQUE (scan_id, target_id, method, url)
);

COMMENT ON TABLE public.http_endpoints IS
    'HTTP surface discovered by engine recon; Phase 2 tasks are built from these rows.';
COMMENT ON COLUMN public.http_endpoints.source IS
    'recon | crawl | openapi | har | manual';

CREATE INDEX IF NOT EXISTS http_endpoints_scan_id_idx ON public.http_endpoints (scan_id);
