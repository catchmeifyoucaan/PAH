-- Persist the evidence-based target profile used to tailor live web scans.
-- The profile contains fingerprints and coverage metadata only, never secrets or response bodies.
ALTER TABLE public.web_campaigns
    ADD COLUMN IF NOT EXISTS target_profile jsonb NOT NULL DEFAULT '{}'::jsonb;

COMMENT ON COLUMN public.web_campaigns.target_profile IS
    'Sanitized service fingerprints, authentication observations, workflow hints, and coverage gaps for a live target.';

ALTER TABLE public.scan_auth_profiles
    ADD COLUMN IF NOT EXISTS mailbox_connection_id bigint;

ALTER TABLE public.http_endpoints
    ADD COLUMN IF NOT EXISTS auth_profiles jsonb NOT NULL DEFAULT '[]'::jsonb;

COMMENT ON COLUMN public.http_endpoints.auth_profiles IS
    'Labels of authenticated browser profiles that discovered this endpoint; labels only, never session material.';

CREATE TABLE IF NOT EXISTS public.web_mailbox_connections (
    id bigserial PRIMARY KEY,
    label text NOT NULL,
    provider text NOT NULL,
    address text NOT NULL,
    secret_ref text NOT NULL,
    status text NOT NULL DEFAULT 'pending',
    last_error text,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT web_mailbox_connections_label_key UNIQUE (label)
);

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'scan_auth_profiles_mailbox_connection_id_fkey'
    ) THEN
        ALTER TABLE public.scan_auth_profiles
            ADD CONSTRAINT scan_auth_profiles_mailbox_connection_id_fkey
            FOREIGN KEY (mailbox_connection_id)
            REFERENCES public.web_mailbox_connections (id)
            ON DELETE SET NULL;
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS web_mailbox_connections_status_idx
    ON public.web_mailbox_connections (status);

COMMENT ON TABLE public.web_mailbox_connections IS
    'Metadata for test mailboxes; credentials and OAuth tokens stay in restricted engine-local secret files.';
COMMENT ON COLUMN public.web_mailbox_connections.provider IS
    'imap | gmail | microsoft_graph';
COMMENT ON COLUMN public.web_mailbox_connections.status IS
    'pending | ready | invalid';
