-- Track live Web2 work independently from workflow metadata state. A lease is
-- heartbeated by the worker that owns the operation and released on exit.
CREATE TABLE IF NOT EXISTS public.web_scan_execution_leases (
    lease_id text PRIMARY KEY,
    scan_id bigint NOT NULL REFERENCES public.scans (id) ON DELETE CASCADE,
    worker_kind text NOT NULL,
    metadata_id bigint,
    heartbeat_at timestamptz NOT NULL DEFAULT now(),
    cancel_requested_at timestamptz,
    inserted_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS web_scan_execution_leases_scan_heartbeat_idx
    ON public.web_scan_execution_leases (scan_id, heartbeat_at);

COMMENT ON TABLE public.web_scan_execution_leases IS
    'Live Web2 recon, campaign, and workflow owners. Fresh heartbeats represent active work; workflow metadata alone is not a liveness signal.';
