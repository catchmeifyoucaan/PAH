-- PAH Gate Post-Scripts
-- Every vulnerability finding gets gated through these post-scripts during a PAH campaign.
-- Each script is a self-contained AI prompt template that the engine runs against findings.
-- Idempotent: uses DO blocks with IF NOT EXISTS checks (post_scripts has no unique constraint).

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.post_scripts WHERE name = 'pah-gate25-production-exploitability') THEN
        INSERT INTO public.post_scripts (name, description, content, output_format)
        VALUES (
            'pah-gate25-production-exploitability',
            'Gate 2.5: Assesses whether a runtime-confirmed vulnerability is exploitable in a real production deployment, replacing all cheat codes with real-world calls.',
            $script$
You are a senior smart contract security auditor applying PAH Gate 2.5 (Production Exploitability).

Repository: {{repo_full}}
Scan commit: {{commit_sha}}
Repository scope: {{repo_scope}}

Finding and workflow evidence:
{{finding}}

Prior post-script artifacts:
{{enrichments}}

Task:
Determine whether every non-natural precondition in this finding is reachable in a real production deployment.

IMPORTANT RULES:
1. Identify ALL preconditions required for this exploit. A precondition is any condition that must hold for the exploit to succeed.
2. For each precondition, determine if it is reachable in production (not just in a Foundry test with cheat codes).
3. Replace any Foundry cheat codes (vm.store, vm.mockCall, vm.prank, vm.startPrank, vm.warp, vm.roll, deal, hoax, etc.) with real, production-available operations.
4. If a precondition requires an unrealistic setup (e.g., controlling the block producer, infinite gas, impossible token balances), mark it as UNREACHABLE.
5. Map the full production chain from attacker's starting position to exploit completion, using only production-available operations.
6. Identify the fork context needed to reproduce: chain ID, block number, and RPC endpoint.

Return a structured JSON artifact with:
- verdict: one of "PRODUCTION_EXPLOITABLE" (all preconditions reachable), "CONDITIONALLY_EXPLOITABLE" (some preconditions reachable but with caveats), "UNREACHABLE" (critical precondition cannot be met in production), "INCONCLUSIVE" (cannot determine from available information)
- preconditions: array of objects each with class (string), description (string), is_reachable (boolean), reachability_reasoning (string)
- production_chain: string describing the end-to-end production exploit flow
- fork_context: object with chain (chain ID or name string), block (block number or "latest"), rpc (RPC endpoint URL string or null if unknown)
- summary: string summarizing the Gate 2.5 assessment
- confidence: number from 1-10 (10 = highly confident)

Be conservative. If you cannot determine reachability with high confidence, mark the precondition as unreachable and explain what information is missing.
$script$,
            '{"verdict":"string","preconditions":"array","production_chain":"string","fork_context":"object","summary":"string","confidence":"number"}'
        );
    END IF;

    IF NOT EXISTS (SELECT 1 FROM public.post_scripts WHERE name = 'pah-gate3-reportability') THEN
        INSERT INTO public.post_scripts (name, description, content, output_format)
        VALUES (
            'pah-gate3-reportability',
            'Gate 3: Checks whether a production-exploitable finding is reportable against a specific bug bounty program, running adversarial triage to find kill paths.',
            $script$
You are a senior bug bounty submission reviewer applying PAH Gate 3 (Reportability).

Repository: {{repo_full}}
Scan commit: {{commit_sha}}
Repository scope: {{repo_scope}}

Finding and workflow evidence:
{{finding}}

Prior post-script artifacts, including Gate 2.5:
{{enrichments}}

Program scoping and rules supplied for this scan:
{{extra.pah_program_context}}

Task:
Evaluate this finding against ALL 9 reportability checklist items (R-001 through R-009) and run adversarial triage to find kill paths.

REPORTABILITY CHECKLIST:

R-001 (In Scope): Is the affected code/repo in scope for the program? Check the in_scope list.
R-002 (Out of Scope): Is the vulnerability type or attack vector explicitly out of scope? Check the out_of_scope list.
R-003 (Exploitability): Is the issue practically exploitable in a production setting (from Gate 2.5)?
R-004 (Impact): Does the issue cause actual harm (financial loss, fund lock, permanent DoS, etc.)?
R-005 (Design vs Implementation): Is this a design flaw (potentially in scope) or an implementation bug (typically in scope)? Pure design suggestions may be excluded.
R-006 (Duplication): Could this be a duplicate of a known issue listed in the program's known issues?
R-007 (Admin/Capability): Does the exploit require admin privileges or special capabilities that the program excludes?
R-008 (Known Issue): Is this issue already disclosed or documented as known?
R-009 (Front-run/MEV): Is the exploit dependent on front-running or MEV extraction that the program excludes?

ADVERSARIAL TRIAGE:
For each of the 5 kill paths below, attempt to construct a convincing argument that the finding should be killed:

1. EXPLOITABILITY_ATTACK: Argue that the exploit is not practically achievable (unrealistic preconditions, insufficient control, prohibitive cost).
2. SCOPE_ATTACK: Argue that the affected code or vulnerability class is out of scope.
3. IMPACT_ATTACK: Argue that the impact does not meet the program's minimum severity threshold.
4. DESIGN_ATTACK: Argue that the issue is a design choice, not a security vulnerability.
5. DUPLICATION_ATTACK: Argue that this is known or a duplicate.

For each kill path, provide your strongest adversarial argument AND your rebuttal explaining why the finding survives (or does not).

Return a structured JSON artifact with:
- program: the program slug/name
- program_source: where this program config was loaded from
- reportability_verdict: one of "REPORTABLE" (passes all 9 checks), "POTENTIALLY_REPORTABLE" (passes most checks with minor caveats), "NOT_REPORTABLE" (fails one or more critical checks), "INCONCLUSIVE" (cannot determine)
- checklist: object with each R-item (R-001 through R-009) having status (boolean or "uncertain"), reasoning (string), citation (string or null)
- adversarial_review: object with each kill path having attack (string), rebuttal (string), survived (boolean)
- summary: string summarizing the Gate 3 assessment
$script$,
            '{"program":"string","program_source":"string","reportability_verdict":"string","checklist":"object","adversarial_review":"object","summary":"string"}'
        );
    END IF;

    IF NOT EXISTS (SELECT 1 FROM public.post_scripts WHERE name = 'pah-gate4-payability') THEN
        INSERT INTO public.post_scripts (name, description, content, output_format)
        VALUES (
            'pah-gate4-payability',
            'Gate 4: Assesses whether a reportable finding meets the payout criteria of a specific bug bounty program, mapping impact to the severity grid.',
            $script$
You are a bug bounty payout calculator applying PAH Gate 4 (Payability).

Repository: {{repo_full}}
Scan commit: {{commit_sha}}
Repository scope: {{repo_scope}}

Finding and workflow evidence:
{{finding}}

Prior post-script artifacts, including Gates 2.5 and 3:
{{enrichments}}

Program payout configuration supplied for this scan:
{{extra.pah_program_context}}

Task:
Calculate whether this finding qualifies for a payout under the program's severity grid.

ASSESSMENT CRITERIA:
1. Actual Impact: What is the real, practical impact of this vulnerability? Consider worst-case but realistic scenarios.
2. Attacker Cost: How much does it cost the attacker to execute this exploit? Include gas costs, capital requirements, setup costs, and opportunity costs.
3. Estimated Value at Risk: What is the maximum value that could be extracted or destroyed in a single exploit attempt?
4. Attacker Net Profit: After subtracting attacker costs from the value extracted, is there a net profit? (If not, the exploit may not be economically rational.)
5. Severity Mapping: Map the impact to the program's severity grid (Critical, High, Medium, Low, Informational). Consider both the technical severity and the program's own definitions.

PAYOUT GRID REFERENCE:
Use the severity grid in the supplied program context. If it is absent, return NOT_PAYABLE.

Return a structured JSON artifact with:
- program: the program slug/name
- severity_grid_source: where the severity grid config was loaded from
- payout_verdict: one of "CRITICAL" (matches Critical criteria), "HIGH" (matches High criteria), "MEDIUM" (matches Medium criteria), "LOW" (matches Low criteria), "INFORMATIONAL" (no payout, informational only), "NOT_PAYABLE" (does not qualify under any severity tier)
- actual_impact: string describing the real-world impact
- attacker_cost_usd: estimated cost in USD for the attacker to execute (number or null)
- estimated_value_usd: estimated maximum value at risk in USD (number or null)
- attacker_net_profit_possible: boolean indicating whether attacker can net profit after costs
- severity_grid_used: the severity grid that was applied
- severity_justification: string explaining the severity mapping
- meets_min_payout: boolean
- meets_poc_requirement: boolean
- meets_kyc_requirement: boolean or null
- summary: string summarizing the Gate 4 assessment
$script$,
            '{"program":"string","severity_grid_source":"string","payout_verdict":"string","actual_impact":"string","attacker_cost_usd":"number","estimated_value_usd":"number","attacker_net_profit_possible":"boolean","severity_grid_used":"object","severity_justification":"string","meets_min_payout":"boolean","meets_poc_requirement":"boolean","meets_kyc_requirement":"boolean","summary":"string"}'
        );
    END IF;

    IF NOT EXISTS (SELECT 1 FROM public.post_scripts WHERE name = 'pah-exploit-confirmation') THEN
        INSERT INTO public.post_scripts (name, description, content, output_format)
        VALUES (
            'pah-exploit-confirmation',
            'Generates and runs a Foundry test (or equivalent runtime PoC) to confirm or disprove a vulnerability finding, advancing state to runtime_confirmed or rejected.',
            $script$
You are a smart contract exploit developer building a Foundry proof-of-concept (PoC) test to confirm or disprove a vulnerability finding.

Repository: {{repo_full}}
Scan commit: {{commit_sha}}
Repository scope: {{repo_scope}}
Workspace root: {{workspace_root}}
Workspace layout: {{workspace_layout}}
Workspace manifest: {{workspace_manifest_json}}

Finding and workflow evidence:
{{finding}}

Task:
Generate a complete, runnable Foundry Solidity test that proves or disproves this vulnerability.

RULES:
1. The test must be self-contained - import all necessary interfaces and contracts.
2. Use Foundry's standard test framework (forge-std/Test.sol or similar).
3. You must compile and run the test with `forge test --match-test testPoc` (or the repository's equivalent) using the available shell tools.
4. Use realistic values - real token addresses, real protocol addresses, real account balances where possible.
5. Do NOT use cheat codes that bypass production constraints (e.g., vm.store to set storage directly unless that specific storage slot is reachable via real operations). Prefer vm.startPrank/vm.prank for actor impersonation if that actor is realistic.
6. Include clear assertions that demonstrate the vulnerability (revert, state corruption, value extraction, etc.).
7. If the vulnerability CANNOT be confirmed with a realistic PoC, write a test that proves the impossibility (e.g., the precondition cannot be met, the attack path is blocked, the fix is already in place).

CONFIRMATION CRITERIA:
- Actually executed test passes (exit code 0) and its assertion proves the exploit: state advances to runtime_confirmed.
- Actually executed counter-proof test passes and proves the attack is blocked: state advances to rejected.
- Test does not compile, cannot execute, or lacks an exploit/counter-proof assertion: state remains static_signal.
- Never infer an exit code and never describe output that was not produced by the command.

GUIDELINES:
- If you need to deploy contracts, include deploy scripts in the test setup.
- If the vulnerability depends on a specific blockchain state, fork from a relevant block using vm.createFork.
- Keep the test minimal - only what is needed to prove or disprove the finding.
- Include comments explaining each step.

Return a structured JSON artifact with:
- test_code: the complete Solidity test code as a string
- exit_code: the actual process exit code, or -1 if no command was executed
- command_used: the forge command to run (e.g., "forge test --match-test testPoc -vvv")
- runtime_evidence: exact relevant stdout/stderr from the executed command, or the reason execution was impossible
- state: "runtime_confirmed", "rejected", or "static_signal" under the criteria above
- reasoning: string explaining the test design and what the outcome demonstrates
- foundry_version: string indicating the Foundry version used or expected
$script$,
            '{"test_code":"string","exit_code":"number","command_used":"string","runtime_evidence":"string","state":"string","reasoning":"string","foundry_version":"string"}'
        );
    END IF;

    IF NOT EXISTS (SELECT 1 FROM public.post_scripts WHERE name = 'pah-chain-composition') THEN
        INSERT INTO public.post_scripts (name, description, content, output_format)
        VALUES (
            'pah-chain-composition',
            'Analyzes findings from a scan campaign and identifies composable pairs where one bug enables or amplifies another into a higher-severity compound exploit.',
            $script$
You are a smart contract exploit chain composer applying PAH Chain Composition analysis.

Repository: {{repo_full}}
Scan commit: {{commit_sha}}
Repository scope: {{repo_scope}}

Campaign context:
{{extra.pah_campaign_context}}

Available findings (from current scan):
{{extra.scan_findings}}

Task:
Analyze all findings from this scan and identify composable pairs or chains where multiple vulnerabilities combine into a higher-severity compound exploit.

IMPORTANT: "Low + Low = Critical if composable." Two individually low-severity issues may combine into a critical exploit chain. Do not dismiss combinations based on individual severity alone.

COMPOSITION ANALYSIS:
For each pair or group of findings, evaluate:
1. Does one bug unlock a precondition for another? (e.g., access control bypass + value extraction)
2. Does one bug amplify the impact of another? (e.g., oracle manipulation + liquidation)
3. Do they share the same attack path or actor model?
4. Does the chain bypass individual mitigations that would block each bug alone?
5. What is the combined severity of the chain versus individual findings?

CHAIN PRECONDITIONS:
For each identified chain, list all preconditions that must be met:
- Protocol state conditions (e.g., "oracle must report X", "pool must be imbalanced")
- Actor conditions (e.g., "attacker must hold Y tokens", "attacker must be whitelisted")
- External conditions (e.g., "ETH price must be above Z", "a specific transaction must be mined first")
- Timing conditions (e.g., "must execute within the same block", "must execute before settlement")

Return a structured JSON artifact with:
- chains: array of objects each with:
  - vulnerability_ids: array of finding identifiers that compose this chain
  - composition_score: number from 0-100 (100 = perfectly composable)
  - description: string describing how the findings compose
  - preconditions: array of precondition strings
  - exploit_flow: step-by-step exploit flow string
  - combined_severity: string one of "critical", "high", "medium", "low"
  - individual_severities: array of individual severity strings
  - requires_same_block: boolean
  - requires_mev: boolean
- chain_count: total number of identified chains
- summary: string overview of chain analysis
$script$,
            '{"chains":"array","chain_count":"number","summary":"string"}'
        );
    END IF;

    IF NOT EXISTS (SELECT 1 FROM public.post_scripts WHERE name = 'pah-coverage-update') THEN
        INSERT INTO public.post_scripts (name, description, content, output_format)
        VALUES (
            'pah-coverage-update',
            'Assigns honest PAH Depth ratings to targets/components based on scan results, following the human-edge coverage model.',
            $script$
You are a PAH coverage auditor applying the human-edge coverage depth model.

Repository: {{repo_full}}
Scan commit: {{commit_sha}}
Repository scope: {{repo_scope}}

Campaign context:
{{extra.pah_campaign_context}}

Scan results organized by component:
{{extra.scan_results_by_component}}

Previous coverage state (if available):
{{extra.pah_coverage_backlog}}

Task:
Assign an honest PAH Depth rating to each component/target from this scan campaign.

DEPTH DEFINITIONS (from PAH human-edge coverage rules):
- untouched: Not reviewed in this campaign.
- shallow: Grep/TODO/skim only. Quick surface-level checks, automated tool output, or pattern matching without deep analysis.
- medium: Paths + attacker model analyzed. Code paths traced, attacker capabilities assessed, but no adversarial PoC written.
- deep: Invariants stated AND PoC / differential / documented demotion. Both the security invariants are explicitly documented AND there is a proof (PoC, differential analysis, or documented demotion) that justifies the depth assessment.

RULES:
1. You may NOT assign "deep" without documenting the invariants and evidence (PoC/differential/demotion).
2. "shallow" is the default for automated scan output without manual analysis.
3. "untouched" means no review was performed - do not assign if any review occurred.
4. "skipped" means intentionally excluded (e.g., out of scope, non-mainnet, feature-gated).
5. Be honest and conservative. Prefer a lower depth over an inflated one.
6. If a component has a mix of shallow and deep sub-components, the overall rating may be medium.

For each target/component, determine:
1. What level of analysis was actually performed in this scan?
2. Are the invariants documented?
3. Is there a PoC or counter-proof for the findings?
4. What is the honest depth rating?

Return a structured JSON artifact with:
- targets: array of objects each with:
  - component: string (component or target name)
  - depth: string one of "untouched", "shallow", "medium", "deep", "skipped"
  - invariants: string describing the documented invariants (or null if none)
  - findings: string or array summarizing findings in this component
  - notes: string with any additional notes
  - deep_pct: number (0-100) for the percentage of the component that is at deep depth
- overall_notes: string with overall coverage assessment
$script$,
            '{"targets":"array","overall_notes":"string"}'
        );
    END IF;
END;
$$;
