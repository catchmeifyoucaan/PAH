UPDATE public.steps s
SET output_format = '{
  "hypothesis_summary":"string",
  "hypothesis_vulnerability_type":"string",
  "hypothesis_explanation":"string",
  "hypothesis_file_path":"string",
  "hypothesis_line":"number",
  "hypothesis_trigger_flow":"array",
  "hypothesis_malicious_input_example":"string",
  "hypothesis_malicious_actor":"string",
  "hypothesis_exploitable":"boolean",
  "pah_initial_state":"string",
  "hypothesis_class":"string"
}'
FROM public.llm_workflows w
WHERE w.name = 'pah-full-audit'
  AND s.id = ANY(w.step_ids)
  AND s.depth = 2;

UPDATE public.steps s
SET content = $prompt$
You are confirming exploitability and composing chains in {{repo_full}}.

Finding under review:
- Vulnerability: {{hypothesis_vulnerability_type}}
- Summary: {{hypothesis_summary}}
- Location: {{hypothesis_file_path}}:{{hypothesis_line}}
- Explanation: {{hypothesis_explanation}}
- Trigger: {{hypothesis_trigger_flow}}
- Malicious input: {{hypothesis_malicious_input_example}}
- Malicious actor: {{hypothesis_malicious_actor}}
- Initial PAH state: {{pah_initial_state}}
- Hypothesis class: {{hypothesis_class}}

Build, compile, and execute a minimal runtime PoC or counter-proof using the repository's real test runner and the available shell tools.
1. Record the exact forge/hardhat/anvil command that you actually executed and the relevant stdout/stderr.
2. A passing exploit assertion may set pah_current_state to runtime_confirmed. A passing counter-proof assertion may set it to rejected.
3. If the test did not execute, did not compile, or lacks a decisive assertion, keep pah_current_state as static_signal. Never infer command output or an exit code.
4. List all preconditions and flag any requiring vm.store or other non-production state fabrication.
5. Consider chains only with other runtime-confirmed findings actually present in the supplied context.

Only runtime evidence earns runtime_confirmed. Put exact command output in runtime_artifact and an explicit blocker or counter-proof in counter_proof.
$prompt$,
    output_format = '{
      "pah_current_state":"string",
      "poc_command":"string",
      "poc_preconditions":"array",
      "preconditions_reachable":"boolean",
      "chain_composition":"string",
      "chain_critical":"boolean",
      "runtime_artifact":"string",
      "counter_proof":"string"
    }'
FROM public.llm_workflows w
WHERE w.name = 'pah-full-audit'
  AND s.id = ANY(w.step_ids)
  AND s.depth = 3;

UPDATE public.steps s
SET content = $prompt$
You are packaging runtime evidence for a PAH finding in {{repo_full}} before ordered post-processing gates run.

Finding:
- Vulnerability: {{hypothesis_vulnerability_type}}
- Summary: {{hypothesis_summary}}
- Location: {{hypothesis_file_path}}:{{hypothesis_line}}
- Explanation: {{hypothesis_explanation}}
- Trigger: {{hypothesis_trigger_flow}}
- Malicious input: {{hypothesis_malicious_input_example}}
- Malicious actor: {{hypothesis_malicious_actor}}
- Exploitable signal: {{hypothesis_exploitable}}
- Current PAH state: {{pah_current_state}}
- PoC command: {{poc_command}}
- PoC preconditions: {{poc_preconditions}}
- Preconditions reachable: {{preconditions_reachable}}
- Runtime artifact: {{runtime_artifact}}
- Counter-proof: {{counter_proof}}

Copy the hypothesis fields into the canonical terminal finding fields without changing their meaning. Do not perform prose-only state promotions. Preserve pah_final_state as runtime_confirmed only when runtime_artifact contains exact evidence from an actually executed test with a decisive exploit assertion. Preserve rejected when a passing counter-proof proves the path is blocked. Otherwise use static_signal.

Gate 2.5, Gate 3, Gate 4, severity, payout, and submission readiness are evaluated by ordered post-scripts with their own artifacts. Set production_path, reportable, payable, and submission_ready to false here. Set program_slug to an empty string, min_reward and max_reward to 0, and program_severity to unassigned. Summarize the evidence and next required gate in report_notes. No workflow narrative may produce submission_ready.
$prompt$
FROM public.llm_workflows w
WHERE w.name = 'pah-full-audit'
  AND s.id = ANY(w.step_ids)
  AND s.depth = 4;
