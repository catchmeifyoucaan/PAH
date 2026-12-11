-- Phase 2 for live web targets: the autonomous campaign state and its task
-- queue. Additive and idempotent; repository scans never write these tables.

CREATE TABLE IF NOT EXISTS public.web_campaigns (
    id bigserial PRIMARY KEY,
    scan_id bigint NOT NULL REFERENCES public.scans (id) ON DELETE CASCADE,
    phase text NOT NULL DEFAULT 'learn',
    state text NOT NULL DEFAULT 'pending',
    stop_reason text,
    budget jsonb NOT NULL DEFAULT '{}'::jsonb,
    counters jsonb NOT NULL DEFAULT '{}'::jsonb,
    started_at timestamptz,
    finished_at timestamptz,
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT web_campaigns_scan_id_key UNIQUE (scan_id)
);

COMMENT ON TABLE public.web_campaigns IS
    'One autonomous grind campaign per live web scan; persists phase and stop reason.';
COMMENT ON COLUMN public.web_campaigns.phase IS
    'learn | map | coordinate | attack | validate | report | stopped';
COMMENT ON COLUMN public.web_campaigns.state IS
    'pending | running | paused | stopped | completed';

CREATE TABLE IF NOT EXISTS public.web_tasks (
    id bigserial PRIMARY KEY,
    scan_id bigint NOT NULL REFERENCES public.scans (id) ON DELETE CASCADE,
    campaign_id bigint REFERENCES public.web_campaigns (id) ON DELETE CASCADE,
    target_id bigint REFERENCES public.scan_targets (id) ON DELETE SET NULL,
    endpoint_id bigint REFERENCES public.http_endpoints (id) ON DELETE SET NULL,
    vuln_class text NOT NULL,
    auth_profile text NOT NULL DEFAULT 'none',
    priority integer NOT NULL DEFAULT 0,
    state text NOT NULL DEFAULT 'pending',
    attempts integer NOT NULL DEFAULT 0,
    vulnerability_id bigint,
    summary text,
    input jsonb NOT NULL DEFAULT '{}'::jsonb,
    result jsonb,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

COMMENT ON TABLE public.web_tasks IS
    'The unit of work for a web campaign: one endpoint x vulnerability class.';
COMMENT ON COLUMN public.web_tasks.state IS
    'pending | running | done | no_signal | grouped | blocked_by_scope | skipped | failed';

CREATE UNIQUE INDEX IF NOT EXISTS web_tasks_scan_endpoint_class_profile_key
    ON public.web_tasks (scan_id, COALESCE(endpoint_id, 0), vuln_class, auth_profile);
CREATE INDEX IF NOT EXISTS web_tasks_scan_state_idx ON public.web_tasks (scan_id, state, priority DESC);
