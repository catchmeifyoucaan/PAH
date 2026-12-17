-- Full, checksummed skill packs can include references, scripts, and templates.
-- Existing skills remain compatible as an empty pack file list.
ALTER TABLE public.agent_skills
    ADD COLUMN IF NOT EXISTS pack_files jsonb NOT NULL DEFAULT '[]'::jsonb;

UPDATE public.agent_skills
SET pack_files = '[]'::jsonb
WHERE pack_files IS NULL;

ALTER TABLE public.agent_skills
    ALTER COLUMN pack_files SET DEFAULT '[]'::jsonb,
    ALTER COLUMN pack_files SET NOT NULL;
