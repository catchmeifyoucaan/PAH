-- Web campaign execution and validation artifacts are scan-owned evidence.
-- Keep the allowed values synchronized with artifact_type values emitted by
-- engine/open_kritt_engine/worker.py.
ALTER TABLE public.scan_artifacts
    DROP CONSTRAINT IF EXISTS scan_artifacts_artifact_type_check;

ALTER TABLE public.scan_artifacts
    ADD CONSTRAINT scan_artifacts_artifact_type_check
    CHECK (
        artifact_type IN (
            'recon',
            'proof',
            'replay',
            'notes',
            'scope_log',
            'other',
            'web_task_execution',
            'web_candidate_diagnostics',
            'web_validation_candidate'
        )
    );
