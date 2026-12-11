-- Auth profiles for live web targets. Only metadata lives in Postgres; secret
-- material stays in a 0600 file under ENGINE_DATA_DIR/auth-profiles/<scan_id>/.
CREATE TABLE IF NOT EXISTS public.scan_auth_profiles (
    id bigserial PRIMARY KEY,
    scan_id bigint NOT NULL REFERENCES public.scans (id) ON DELETE CASCADE,
    label text NOT NULL,
    kind text NOT NULL DEFAULT 'cookie',
    role text,
    secret_ref text NOT NULL,
    status text NOT NULL DEFAULT 'missing',
    last_error text,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT scan_auth_profiles_scan_label_key UNIQUE (scan_id, label)
);

COMMENT ON TABLE public.scan_auth_profiles IS
    'Auth profile metadata; secrets are never stored in this table.';
COMMENT ON COLUMN public.scan_auth_profiles.kind IS
    'cookie | bearer | basic | header';
COMMENT ON COLUMN public.scan_auth_profiles.secret_ref IS
    'Filename under ENGINE_DATA_DIR/auth-profiles/<scan_id>/ (0700/0600).';
COMMENT ON COLUMN public.scan_auth_profiles.status IS
    'missing | ready | invalid';

CREATE INDEX IF NOT EXISTS scan_auth_profiles_scan_idx ON public.scan_auth_profiles (scan_id);
