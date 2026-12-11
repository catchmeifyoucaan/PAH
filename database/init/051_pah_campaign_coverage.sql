-- Keep repository and live-target scans visible in the PAH evidence control plane.
-- Additive and idempotent so it is safe on databases initialized before this field existed.
ALTER TABLE public.pah_targets
    ADD COLUMN IF NOT EXISTS findings text;

-- Older repository scans were not given PAH campaign rows. Backfill them so
-- existing findings and artifacts can be reached from the PAH dashboard.
INSERT INTO public.pah_campaigns (
    scan_id,
    mode,
    status,
    config,
    started_at,
    completed_at
)
SELECT
    scan.id,
    'discovery',
    CASE
        WHEN scan.status = 'completed' THEN 'completed'
        WHEN scan.status = 'stopped' THEN 'stopped'
        WHEN scan.status = 'failed' THEN 'failed'
        ELSE 'active'
    END,
    jsonb_build_object(
        'workflowId', workflow.id::text,
        'workflowName', workflow.name,
        'targetProfile', COALESCE(scan.configuration ->> 'target_profile', workflow.target_profile, 'repository'),
        'targetKind', scan.target_kind,
        'createdWithScan', true,
        'backfilled', true
    ),
    scan.inserted_at,
    CASE
        WHEN scan.status IN ('completed', 'stopped', 'failed') THEN scan.updated_at
        ELSE NULL
    END
FROM public.scans AS scan
JOIN public.llm_workflows AS workflow ON workflow.id = scan.workflow_id
WHERE NOT EXISTS (
    SELECT 1
    FROM public.pah_campaigns AS campaign
    WHERE campaign.scan_id = scan.id
);
