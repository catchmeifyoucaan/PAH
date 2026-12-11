-- Keep discovered request body field names separately from query parameters.
-- Recon stores names only; submitted request values are never persisted here.
ALTER TABLE public.http_endpoints
    ADD COLUMN IF NOT EXISTS body_params jsonb NOT NULL DEFAULT '[]'::jsonb;

COMMENT ON COLUMN public.http_endpoints.body_params IS
    'Names of request-body fields observed in authorized browser traffic; values are never stored.';
