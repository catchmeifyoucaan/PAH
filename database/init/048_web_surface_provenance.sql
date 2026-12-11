-- Retain route response outcomes and source-level evidence as recon arrives.
-- Values are metadata only; request parameter values and response bodies are not stored.
ALTER TABLE public.scan_targets
    ADD COLUMN IF NOT EXISTS observations jsonb NOT NULL DEFAULT '[]'::jsonb;

ALTER TABLE public.http_endpoints
    ADD COLUMN IF NOT EXISTS response_status integer;

ALTER TABLE public.http_endpoints
    ADD COLUMN IF NOT EXISTS observations jsonb NOT NULL DEFAULT '[]'::jsonb;

COMMENT ON COLUMN public.scan_targets.observations IS
    'Source, observation time, confidence, and scope decision for each discovered host; no secrets or response bodies.';

COMMENT ON COLUMN public.http_endpoints.response_status IS
    'Most recently observed HTTP response status; NULL means runtime status has not yet been observed.';

COMMENT ON COLUMN public.http_endpoints.observations IS
    'Source, observation time, confidence, scope decision, and safe response metadata for route discovery.';
