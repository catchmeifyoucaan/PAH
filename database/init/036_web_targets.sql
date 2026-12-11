-- Live web targets: a scan target is no longer always a git repository.
-- Repository scans keep the default, so existing rows are unchanged.
ALTER TABLE public.scans
    ADD COLUMN IF NOT EXISTS target_kind text NOT NULL DEFAULT 'repository',
    ADD COLUMN IF NOT EXISTS target_spec jsonb;

COMMENT ON COLUMN public.scans.target_kind IS
    'repository | web_app | domain | domain_list';
COMMENT ON COLUMN public.scans.target_spec IS
    'Normalized live target: { kind, entries: [host...], start_urls: [url...] }';

CREATE INDEX IF NOT EXISTS scans_target_kind_idx ON public.scans (target_kind);
