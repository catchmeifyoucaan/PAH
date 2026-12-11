-- Target-aware resource catalog with explicit provenance. Existing resources are
-- classified without rewriting their authored content; new managed packs get
-- content hashes and source revisions from the backend seeder.

ALTER TABLE public.llm_workflows
    ADD COLUMN IF NOT EXISTS target_profile text NOT NULL DEFAULT 'all',
    ADD COLUMN IF NOT EXISTS managed_by text,
    ADD COLUMN IF NOT EXISTS resource_version integer NOT NULL DEFAULT 1,
    ADD COLUMN IF NOT EXISTS source_revision text,
    ADD COLUMN IF NOT EXISTS content_hash text,
    ADD COLUMN IF NOT EXISTS stale boolean NOT NULL DEFAULT false;

ALTER TABLE public.post_scripts
    ADD COLUMN IF NOT EXISTS target_profile text NOT NULL DEFAULT 'all',
    ADD COLUMN IF NOT EXISTS managed_by text,
    ADD COLUMN IF NOT EXISTS resource_version integer NOT NULL DEFAULT 1,
    ADD COLUMN IF NOT EXISTS source_revision text,
    ADD COLUMN IF NOT EXISTS content_hash text,
    ADD COLUMN IF NOT EXISTS stale boolean NOT NULL DEFAULT false;

ALTER TABLE public.agent_skills
    ADD COLUMN IF NOT EXISTS target_profile text NOT NULL DEFAULT 'all',
    ADD COLUMN IF NOT EXISTS managed_by text,
    ADD COLUMN IF NOT EXISTS resource_version integer NOT NULL DEFAULT 1,
    ADD COLUMN IF NOT EXISTS source_revision text,
    ADD COLUMN IF NOT EXISTS content_hash text,
    ADD COLUMN IF NOT EXISTS stale boolean NOT NULL DEFAULT false;

ALTER TABLE public.severity_rankers
    ADD COLUMN IF NOT EXISTS target_profile text NOT NULL DEFAULT 'all',
    ADD COLUMN IF NOT EXISTS managed_by text,
    ADD COLUMN IF NOT EXISTS resource_version integer NOT NULL DEFAULT 1,
    ADD COLUMN IF NOT EXISTS source_revision text,
    ADD COLUMN IF NOT EXISTS content_hash text,
    ADD COLUMN IF NOT EXISTS stale boolean NOT NULL DEFAULT false;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'llm_workflows_target_profile_check') THEN
        ALTER TABLE public.llm_workflows ADD CONSTRAINT llm_workflows_target_profile_check
            CHECK (target_profile IN ('all', 'repository', 'web2', 'web3'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'post_scripts_target_profile_check') THEN
        ALTER TABLE public.post_scripts ADD CONSTRAINT post_scripts_target_profile_check
            CHECK (target_profile IN ('all', 'repository', 'web2', 'web3'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'agent_skills_target_profile_check') THEN
        ALTER TABLE public.agent_skills ADD CONSTRAINT agent_skills_target_profile_check
            CHECK (target_profile IN ('all', 'repository', 'web2', 'web3'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'severity_rankers_target_profile_check') THEN
        ALTER TABLE public.severity_rankers ADD CONSTRAINT severity_rankers_target_profile_check
            CHECK (target_profile IN ('all', 'repository', 'web2', 'web3'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'llm_workflows_resource_version_check') THEN
        ALTER TABLE public.llm_workflows ADD CONSTRAINT llm_workflows_resource_version_check CHECK (resource_version > 0);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'post_scripts_resource_version_check') THEN
        ALTER TABLE public.post_scripts ADD CONSTRAINT post_scripts_resource_version_check CHECK (resource_version > 0);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'agent_skills_resource_version_check') THEN
        ALTER TABLE public.agent_skills ADD CONSTRAINT agent_skills_resource_version_check CHECK (resource_version > 0);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'severity_rankers_resource_version_check') THEN
        ALTER TABLE public.severity_rankers ADD CONSTRAINT severity_rankers_resource_version_check CHECK (resource_version > 0);
    END IF;
END $$;

-- Classify known built-in PAH assets. Keep their content unchanged and flag the
-- missing upstream revision/hash so the UI does not misrepresent seed time as
-- proof that the source has been reviewed.
UPDATE public.llm_workflows
SET target_profile = CASE
    WHEN name ILIKE 'pah-%' OR name = 'Cosmos ABCI Panic Halt Review' THEN 'web3'
    WHEN name ILIKE 'Web target — %' THEN 'web2'
    WHEN name = 'external-flow-analysis' THEN 'repository'
    ELSE target_profile
END,
managed_by = coalesce(managed_by, 'legacy');

UPDATE public.post_scripts
SET target_profile = CASE
    WHEN name IN (
        'PAH Judge', 'pah-gate25-production-exploitability', 'pah-gate3-reportability',
        'pah-gate4-payability', 'pah-exploit-confirmation', 'pah-chain-composition',
        'pah-coverage-update', 'pah-coverage-tracker', 'pah-chain-composer',
        'Resource exhaustion'
    ) THEN 'web3'
    WHEN name IN ('Patched since', 'PoC Creator', 'Report Creator') THEN 'repository'
    ELSE target_profile
END,
managed_by = coalesce(managed_by, 'legacy');

UPDATE public.agent_skills
SET target_profile = CASE
    WHEN slug LIKE 'pah-%' OR slug ~* '(solidity|defi|foundry|flashloan|flash-loan|mev|evm|cosmos|solana|smart-contract)'
        THEN 'web3'
    WHEN slug ~* '(owasp|burp|web|api|sentry|django|graphql|openapi|browser|auth)'
        THEN 'web2'
    ELSE target_profile
END,
managed_by = coalesce(managed_by, 'legacy');

UPDATE public.severity_rankers
SET target_profile = CASE
    WHEN name IN ('Blockchain security triage', 'PAH program-aware severity') THEN 'web3'
    ELSE target_profile
END,
managed_by = coalesce(managed_by, 'legacy');

CREATE INDEX IF NOT EXISTS llm_workflows_target_profile_idx ON public.llm_workflows (target_profile);
CREATE INDEX IF NOT EXISTS post_scripts_target_profile_idx ON public.post_scripts (target_profile);
CREATE INDEX IF NOT EXISTS agent_skills_target_profile_idx ON public.agent_skills (target_profile);
CREATE INDEX IF NOT EXISTS severity_rankers_target_profile_idx ON public.severity_rankers (target_profile);
