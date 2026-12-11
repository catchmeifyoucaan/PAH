-- Keep deterministic live-web validation distinct from process execution.
-- Older releases stored confirmed validator results as runtime_execution rows
-- with a fabricated curl command, exit code, and process-output hashes.

ALTER TABLE public.pah_artifacts
    DROP CONSTRAINT IF EXISTS pah_artifacts_kind_check;
ALTER TABLE public.pah_artifacts
    DROP CONSTRAINT IF EXISTS pah_artifacts_producer_check;

UPDATE public.pah_artifacts
SET kind = 'web_validation',
    status = CASE WHEN status = 'verified' THEN 'captured' ELSE status END,
    command = NULL,
    exit_code = NULL,
    stdout_sha256 = NULL,
    stderr_sha256 = NULL,
    verified_at = NULL,
    payload = (coalesce(payload, '{}'::jsonb) - 'replayCommand') || jsonb_build_object(
        'kind', 'web_validation',
        'verificationMethod', 'deterministic_web_validator',
        'validatorStatus', coalesce(payload->>'status', 'confirmed'),
        'suggestedReplayCommand', payload->'replayCommand'
    )
WHERE kind = 'runtime_execution'
  AND producer = 'web_validator';

WITH legacy_web_artifacts AS (
    SELECT
        v.id,
        v.pah_state_artifact,
        v.pah_runtime_result,
        a.manifest_sha256,
        coalesce(v.pah_state_artifact->'replayCommand', v.pah_runtime_result->'replayCommand') AS suggested_replay
    FROM workflows.vulnerabilities AS v
    JOIN public.pah_artifacts AS a ON a.id = v.pah_state_artifact_id
    WHERE a.kind = 'web_validation'
      AND a.producer = 'web_validator'
),
patched AS (
    SELECT
        id,
        (coalesce(pah_state_artifact, '{}'::jsonb)
            - 'command' - 'exitCode' - 'stdoutSha256' - 'stderrSha256' - 'replayCommand')
            || jsonb_build_object(
                'kind', 'web_validation',
                'status', 'captured',
                'repoCommit', 'LIVE_TARGET',
                'verificationMethod', 'deterministic_web_validator',
                'validatorStatus', 'confirmed',
                'suggestedReplayCommand', suggested_replay,
                'manifestSha256', manifest_sha256
            ) AS state_artifact,
        (coalesce(pah_runtime_result, '{}'::jsonb)
            - 'command' - 'exitCode' - 'stdoutSha256' - 'stderrSha256' - 'replayCommand')
            || jsonb_build_object(
                'kind', 'web_validation',
                'status', 'captured',
                'repoCommit', 'LIVE_TARGET',
                'verificationMethod', 'deterministic_web_validator',
                'validatorStatus', 'confirmed',
                'suggestedReplayCommand', suggested_replay,
                'manifestSha256', manifest_sha256
            ) AS runtime_result
    FROM legacy_web_artifacts
)
UPDATE workflows.vulnerabilities AS v
SET pah_state_artifact = patched.state_artifact,
    pah_runtime_result = patched.runtime_result
FROM patched
WHERE v.id = patched.id;

ALTER TABLE public.pah_artifacts
    ADD CONSTRAINT pah_artifacts_kind_check CHECK (
        kind IN (
            'static_signal',
            'runtime_execution',
            'web_validation',
            'production_path',
            'reportability',
            'payability',
            'submission_bundle',
            'counter_proof',
            'coverage',
            'chain_execution'
        )
    );
ALTER TABLE public.pah_artifacts
    ADD CONSTRAINT pah_artifacts_producer_check CHECK (
        producer IN ('engine', 'independent_verifier', 'program_snapshot', 'human', 'web_validator')
    );
