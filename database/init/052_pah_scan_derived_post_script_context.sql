-- Campaign scripts read scan configuration and stored findings at execution time.
-- Leave program policy as an explicit scan input: scope and payout cannot be inferred.
UPDATE public.post_scripts
SET content = replace(
    replace(
        replace(
            replace(content,
                '{{extra.pah_campaign_context}}',
                '{{configuration}}'),
            '{{extra.scan_findings}}',
            '{{related_findings}}'),
        '{{extra.scan_results_by_component}}',
        '{{related_findings}}'),
    '{{extra.pah_coverage_backlog}}',
    'No previous coverage backlog was supplied. Mark prior coverage unknown.'
)
WHERE name IN ('pah-chain-composition', 'pah-coverage-update')
  AND content LIKE '%{{extra.%';
