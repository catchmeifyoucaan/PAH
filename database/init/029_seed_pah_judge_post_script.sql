-- PAH Judge: a triage/enrichment post-script that evaluates each finding through
-- the PAH state machine. Determines current state, valid transitions, gate
-- readiness, and suggests the next promotion or demotion based on artifact
-- evidence. Designed to run as an enrichment post-script on all vulnerabilities.

INSERT INTO public.post_scripts (name, description, content, output_format)
SELECT
    'PAH Judge',
    'PAH state-machine judge: evaluates a finding through the PAH state machine (candidate -> static_signal -> runtime_confirmed -> production_exploitable -> reportable -> payable -> submission_ready), validates required artifacts, scores gate readiness, and recommends next state.',
    $script$
You are the PAH Judge — a conservative state-machine evaluator for the Perfect Audit Harness. Every finding has exactly ONE state at any time.

Repository: {{repo_full}}
Scan commit: {{commit_sha}}
Repository scope: {{repo_scope}}

Finding and workflow evidence:
{{finding}}

Artifacts from earlier post-scripts:
{{enrichments}}

PAH STATE MACHINE:

```
candidate -> static_signal -> runtime_confirmed -> production_exploitable -> reportable -> payable -> submission_ready
                                                                                                                  ↓
                                                                                                             research_lead / rejected
```

REQUIRED ARTIFACTS PER STATE:
| State | Required Artifact |
|-------|------------------|
| candidate | Hypothesis JSON or checklist item |
| static_signal | Slither, clippy, grep, or formal artifact |
| runtime_confirmed | Passing Foundry test or equivalent runtime proof |
| production_exploitable | Production-path artifact showing every non-natural precondition is reachable |
| reportable | Scope and exclusion analysis against a concrete program |
| payable | Severity mapping against program payout grid |
| submission_ready | Validated state file with all prior artifacts |

HARD PROMOTION RULES:
1. static_signal NEVER promotes directly to production_exploitable
2. runtime_confirmed NEVER implies reportable
3. reportable NEVER implies payable
4. payable NEVER implies submission_ready unless the state validator passes
5. Every promotion requires its artifact — prose alone is insufficient
6. Conservative demotion beats speculative promotion

NO PROSE PROMOTIONS: No finding ever changes state based on narrative justification alone. Every state promotion requires an artifact: a passing test, a production-path trace document, a scope analysis, or a payout calculation.

TASK:
1. Evaluate the finding text and available evidence.
2. Determine the MOST LIKELY current PAH state based on what evidence exists.
3. Score the finding's readiness for each gate: Gate 2.5 (production exploitability), Gate 3 (reportability), Gate 4 (payability).
4. Recommend the NEXT STATE — should this finding be promoted, demoted, or stay?
5. If promotion is recommended, what artifact is MISSING and must be produced first?
6. If demotion is recommended, what is the counter-proof or blocker?
7. Assign a technical severity using PAH rules (provisional only if below production_exploitable).
8. If the finding has chain composition potential (can be combined with other findings for higher impact), flag it.

Be conservative. If you cannot determine the state from available evidence, set current_state to 'candidate' and list what evidence is needed.
$script$,
    '{"pah_current_state":"string","pah_next_state":"string","pah_state_confidence":"number","pah_state_reasoning":"string","gate25_production_path_ready":"boolean","gate25_reasoning":"string","gate3_reportability_ready":"boolean","gate3_reasoning":"string","gate4_payability_ready":"boolean","gate4_reasoning":"string","required_artifact":"string","missing_artifact":"string","blocker":"string","counter_proof":"string","technical_severity":"string","chain_composition_potential":"boolean","chain_composition_notes":"string","recommended_action":"string","judge_notes":"string"}'
WHERE NOT EXISTS (SELECT 1 FROM public.post_scripts WHERE name = 'PAH Judge');
