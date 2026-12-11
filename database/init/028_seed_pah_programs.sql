-- PAH Program Registry Seed
-- Bounty program configurations for PAH Gate 3 (Reportability) and Gate 4 (Payability) evaluation.
-- Idempotent: uses ON CONFLICT (slug) DO NOTHING since slug is UNIQUE.

INSERT INTO public.pah_programs (slug, platform, name, url, in_scope, out_of_scope, exclusions, severity_grid, min_payout_severity, require_poc, require_kyc)
VALUES
(
    'immunefi-general',
    'Immunefi',
    'Immunefi General DeFi',
    'https://immunefi.com',
    '["https://github.com/**"]',
    '["Network-level DoS", "Phishing", "Social engineering"]',
    '[]',
    '{"Critical":{"min":50000,"max":1500000},"High":{"min":5000,"max":50000},"Medium":{"min":500,"max":5000}}',
    'Medium',
    true,
    false
),
(
    'hackenproof-general',
    'HackenProof',
    'HackenProof General',
    'https://hackenproof.com',
    '["https://github.com/**"]',
    '["Network-level DoS", "Phishing", "Social engineering"]',
    '[]',
    '{"Critical":{"min":30000,"max":50000},"High":{"min":5000,"max":10000},"Medium":{"min":1000,"max":2000},"Low":{"min":200,"max":700}}',
    'Low',
    true,
    true
),
(
    'cantina-general',
    'Cantina',
    'Cantina DeFi',
    'https://cantina.xyz',
    '["https://github.com/**"]',
    '["Network-level DoS", "Phishing", "Social engineering"]',
    '[]',
    '{"Critical":{"min":50000,"max":500000},"High":{"min":10000,"max":50000},"Medium":{"min":1000,"max":10000},"Low":{"min":100,"max":1000}}',
    'Low',
    true,
    false
),
(
    'codehawks-general',
    'Code4rena/Cantina',
    'Code4rena Competitive Audit',
    null,
    '["https://github.com/**"]',
    '["Network-level DoS", "Phishing", "Social engineering"]',
    '[]',
    '{"Critical":{"min":50000,"max":500000},"High":{"min":5000,"max":50000},"Medium":{"min":500,"max":5000},"Low":{"min":100,"max":500}}',
    'Low',
    true,
    false
)
ON CONFLICT (slug) DO NOTHING;
