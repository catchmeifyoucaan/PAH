-- Post-scripts run after findings are stored. Read their inputs then, not in the scan form.
UPDATE public.post_scripts
SET content = replace(replace(replace(replace(replace(replace(content,
    '{{extra.pah_program_context}}', '{{program_policy}}'),
    '{{extra.bug_bounty_url}}', '{{program_policy}}'),
    '{{extra.pah_campaign_context}}', '{{campaign_context}}'),
    '{{extra.scan_findings}}', '{{scan_findings}}'),
    '{{extra.scan_results_by_component}}', '{{scan_results_by_component}}'),
    '{{extra.pah_coverage_backlog}}', '{{coverage_backlog}}')
WHERE name IN (
    'pah-gate3-reportability', 'pah-gate4-payability',
    'pah-chain-composition', 'pah-coverage-update',
    'pah-gate3-reportability v2 evaluation', 'pah-gate4-payability v2 evaluation',
    'pah-chain-composition v2 evaluation', 'pah-coverage-update v2 evaluation',
    'Is Malicious Actor in scope'
)
AND content LIKE '%{{extra.%';

-- The preceding migration substituted generic placeholders for these inputs.
-- Restore their distinct meanings now that runtime evidence is available.
UPDATE public.post_scripts
SET content = replace(replace(replace(replace(content,
    E'Campaign context:\n{{configuration}}', E'Campaign context:\n{{campaign_context}}'),
    E'Available findings (from current scan):\n{{related_findings}}', E'Available findings (from current scan):\n{{scan_findings}}'),
    E'Scan results organized by component:\n{{related_findings}}', E'Scan results organized by component:\n{{scan_results_by_component}}'),
    'No previous coverage backlog was supplied. Mark prior coverage unknown.', '{{coverage_backlog}}')
WHERE name IN (
    'pah-chain-composition', 'pah-coverage-update',
    'pah-chain-composition v2 evaluation', 'pah-coverage-update v2 evaluation'
)
  AND (
    content LIKE E'%Campaign context:\n{{configuration}}%'
    OR content LIKE E'%Available findings (from current scan):\n{{related_findings}}%'
    OR content LIKE E'%Scan results organized by component:\n{{related_findings}}%'
    OR content LIKE '%No previous coverage backlog was supplied. Mark prior coverage unknown.%'
  );

UPDATE public.post_scripts
SET content = replace(content,
    'If it is absent, return NOT_PAYABLE.',
    'If it is unavailable, return INCONCLUSIVE and do not infer payout eligibility.')
WHERE name IN ('pah-gate4-payability', 'pah-gate4-payability v2 evaluation')
  AND content LIKE '%If it is absent, return NOT_PAYABLE.%';

UPDATE public.post_scripts
SET content = replace(content,
    '"NOT_PAYABLE" (does not qualify under any severity tier)',
    '"NOT_PAYABLE" (does not qualify under any severity tier), "INCONCLUSIVE" (program policy unavailable)')
WHERE name IN ('pah-gate4-payability', 'pah-gate4-payability v2 evaluation')
  AND content LIKE '%"NOT_PAYABLE" (does not qualify under any severity tier)%';

UPDATE public.post_scripts
SET content = content || E'\nIf program_policy.status is unavailable, report an INCONCLUSIVE policy decision. Do not invent program scope, rules, eligibility, or rewards.'
WHERE name IN (
    'pah-gate3-reportability', 'pah-gate4-payability',
    'pah-gate3-reportability v2 evaluation', 'pah-gate4-payability v2 evaluation'
)
  AND content NOT LIKE '%If program_policy.status is unavailable%';

UPDATE public.post_scripts
SET content = content || E'\nSet scope_evaluation to in_scope, out_of_scope, or inconclusive. If program_policy.status is unavailable, set scope_evaluation to inconclusive; the legacy _chip_is_in_scope boolean must not be treated as a definitive scope decision.',
    output_format = (output_format::jsonb || '{"scope_evaluation":"string"}'::jsonb)::text
WHERE name = 'Is Malicious Actor in scope'
  AND content NOT LIKE '%Set scope_evaluation to in_scope%';
