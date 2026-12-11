CREATE TABLE IF NOT EXISTS public.defensive_reviews (
    id uuid PRIMARY KEY,
    kind text NOT NULL,
    target jsonb NOT NULL,
    artifacts jsonb NOT NULL DEFAULT '[]'::jsonb,
    checkpoints jsonb NOT NULL DEFAULT '{}'::jsonb,
    model_provider text NOT NULL DEFAULT 'local',
    model text,
    status text NOT NULL DEFAULT 'queued',
    stage integer NOT NULL DEFAULT 0,
    reason text,
    revision integer NOT NULL DEFAULT 0,
    stage_attempts integer NOT NULL DEFAULT 0,
    budget_seconds integer NOT NULL,
    budget_tokens integer NOT NULL,
    spent_ms integer NOT NULL DEFAULT 0,
    spent_tokens integer NOT NULL DEFAULT 0,
    lease_token uuid,
    lease_started_at timestamptz,
    lease_until timestamptz,
    acceptance jsonb,
    inserted_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS defensive_reviews_queue_idx ON public.defensive_reviews (status, updated_at, lease_until);
