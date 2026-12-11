UPDATE public.post_scripts
SET content = replace(
    replace(
        replace(
            replace(
                replace(
                    replace(
                        replace(
                            replace(
                                replace(
                                    replace(
                                        replace(
                                            replace(
                                                replace(
                                                    replace(content, '{{pah_runtime_result}}', '{{finding}}'),
                                                    '{{pah_production_path}}', '{{enrichments}}'
                                                ),
                                                '{{pah_reportability}}', '{{enrichments}}'
                                            ),
                                            '{{pah_program_context}}', '{{extra.pah_program_context}}'
                                        ),
                                        '{{pah_program_slug}}', '{{extra.pah_program_context}}'
                                    ),
                                    '{{pah_program_platform}}', '{{extra.pah_program_context}}'
                                ),
                                '{{pah_program_in_scope}}', '{{extra.pah_program_context}}'
                            ),
                            '{{pah_program_out_of_scope}}', '{{extra.pah_program_context}}'
                        ),
                        '{{pah_program_exclusions}}', '{{extra.pah_program_context}}'
                    ),
                    '{{pah_program_known_issues}}', '{{extra.pah_program_context}}'
                ),
                '{{pah_program_severity_grid}}', '{{extra.pah_program_context}}'
            ),
            '{{pah_program_min_payout_severity}}', '{{extra.pah_program_context}}'
        ),
        '{{pah_program_require_poc}}', '{{extra.pah_program_context}}'
    ),
    '{{pah_program_require_kyc}}', '{{extra.pah_program_context}}'
)
WHERE name IN (
    'pah-gate25-production-exploitability',
    'pah-gate3-reportability',
    'pah-gate4-payability'
);

UPDATE public.post_scripts
SET content = replace(
    replace(
        replace(
            replace(content, '{{pah_campaign_context}}', '{{extra.pah_campaign_context}}'),
            '{{scan_findings}}', '{{extra.scan_findings}}'
        ),
        '{{scan_results_by_component}}', '{{extra.scan_results_by_component}}'
    ),
    '{{pah_coverage_backlog}}', '{{extra.pah_coverage_backlog}}'
)
WHERE name IN ('pah-chain-composition', 'pah-coverage-update');

UPDATE public.post_scripts
SET content = replace(
    replace(
        replace(
            replace(
                replace(content, '{{_chip_resource_exhaustion}}', '{{enrichments}}'),
                '{{_chip_patched}}', '{{enrichments}}'
            ),
            '{{_chip_ease_of_exploitability}}', '{{enrichments}}'
        ),
        '{{_chip_poc_created}}', '{{enrichments}}'
    ),
    '{{_chip_report_ready}}', '{{enrichments}}'
)
WHERE name = 'PAH Judge';

UPDATE public.post_scripts
SET content = replace(
    replace(
        replace(
            replace(
                replace(
                    content,
                    'The test must compile and run with `forge test -m testPoc` (or equivalent).',
                    'You must compile and run the test with `forge test --match-test testPoc` (or the repository''s equivalent) using the available shell tools.'
                ),
                '- TEST PASSES (exit code 0): The vulnerability is confirmed. State advances to runtime_confirmed.',
                '- Actually executed test passes (exit code 0) and its assertion proves the exploit: state advances to runtime_confirmed.'
            ),
            '- TEST FAILS (exit code 1): The vulnerability could not be confirmed. State advances to rejected with evidence.',
            '- An actually executed counter-proof test that passes and proves the attack is blocked advances to rejected. A test that cannot compile or execute remains static_signal. Never infer an exit code.'
        ),
        'runtime_evidence: string describing what stdout/stderr showed (or would show) when the test ran',
        'runtime_evidence: exact relevant stdout/stderr from the executed command, or the reason execution was impossible'
    ),
    'state: "runtime_confirmed" if the test passes (exit_code 0), "rejected" if it fails (exit_code 1)',
    'state: "runtime_confirmed", "rejected", or "static_signal" under the confirmation criteria'
)
WHERE name = 'pah-exploit-confirmation';
