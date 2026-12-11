ALTER TABLE workflows.vulnerabilities
    ADD COLUMN IF NOT EXISTS review_status text NOT NULL DEFAULT 'unreviewed',
    ADD COLUMN IF NOT EXISTS review_revision integer NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS workflows.finding_reviews (
    vulnerability_id bigint NOT NULL REFERENCES workflows.vulnerabilities(id) ON DELETE CASCADE,
    revision integer NOT NULL CHECK (revision > 0),
    status text NOT NULL CHECK (status IN ('unreviewed', 'needs_evidence', 'confirmed', 'false_positive', 'accepted_risk', 'fixed')),
    rationale text NOT NULL CHECK (char_length(rationale) BETWEEN 1 AND 2000),
    recorded_at timestamp with time zone NOT NULL DEFAULT now(),
    PRIMARY KEY (vulnerability_id, revision)
);
