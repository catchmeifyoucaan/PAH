# Web2 campaign and reference research

Research snapshot dated 2026-12-14. This document records the sources supplied for the Web2 improvement work, the current PAH behavior that matters, and a design for a more adaptive campaign.

## Source access and limits

| Source | Review status | What was reviewed |
| --- | --- | --- |
| [HuntDeck disclosed reports](https://huntdeck.io/disclosed) | Reviewed in Chromium | The page loads with HTTP 200 in Chromium. On 2026-12-14 it displayed 11,699 reports, updated about 8 hours earlier, with 100 rows per page and sort controls for newest, bounty, and votes. The documented API URL still returned a browser challenge when opened directly. |
| [HuntDeck GitHub](https://github.com/mdpsec/huntdeck) | Reviewed | Repository metadata, README, API documentation, seed documentation, custom-source contract, disclosure API implementation, database schema, OpenAPI specification, and license. |
| [Bug Bounty Hunting Prompts](https://github.com/mdpsec/bug-bounty-hunting-prompts) | Reverified on `main` | Current tree has 66 files, 14 phase prompts, and 13 installable skills. README and adaptation guide say the private helpers, browser fleet, reference corpus, accounts, and orchestration are not included. |
| [BreachQuill article](https://breachquill.com/blog/ai-assisted-guid-to-root/) | Reviewed in Chromium | The supplied URL loads with HTTP 200 and the title “We scanned the scanner: A tale of OS command injection.” BreachQuill's [research index](https://breachquill.com/research/) links to the same slug with a trailing slash. |
| [Elder Plinius public profile](https://github.com/elder-plinius) | Reverified in Chromium | GitHub currently displays 49 repositories over two pages. The exact “60% trained / 3 RCEs” claim did not surface in web search and has no post URL, model, corpus definition, or evaluation details in the supplied material. |
| [Reqon](https://github.com/mzguardit/Reqon) | Reverified | Current root tree has three files: README and two PNG product screenshots. No implementation source is present to substantiate the README's capability claims. Both screenshots were opened and reviewed. |
| User supplied screenshots and notes | Reverified | The five screenshot items and the subdomain, AI-training, XSS, wildcard-certificate, and WebLogic notes are mapped below. |

The earlier shell-only 403 was not a reliable indicator of browser access. The normal Chromium session opened both supplied sites. HuntDeck's visible disclosed page confirmed 11,699 reports; its direct API URL returned a browser challenge during this review. The BreachQuill research index confirmed the correct article title and URL. The HuntDeck software license is the Functional Source License 1.1 with the Apache 2.0 future license. That license covers the software and does not establish reuse rights for source-platform report content.

## Screenshot-by-screenshot re-verification

| Screenshot | Visible evidence | Change the workflow should make |
| --- | --- | --- |
| Scan overview with browser open | One scan view exposes Overview, Findings, Messages, Activity, Exploration, Board, Assets, and Traffic while a live browser is visible. | Make every browser action traceable to the selected hypothesis, target, request ID, response artifact, and next decision. Let the operator inspect, pause, and resume from the scan view without losing the campaign checkpoint. |
| Rate, header, goals, and scope controls | The form shows 5 requests per second in total, a per-request `X-Bug-Bounty` header, a goal about an upload form, and controls to add a site or include/exclude a host. | Parse these as enforceable scan settings. Share the total request counter across recon, browser, broker, command-line validation, redirects, retries, and branches. Protect header values, restrict them to selected hosts, and show remaining budget. |
| Natural-language scan intake | The start form accepts a free-form test brief, links, scope lists, logins, and rate limits. It supports up to 50 files/100 MB and names HAR, OpenAPI, Postman, Burp exports, logs, and configs. It shows wallet balance/billed usage, includes an authorization confirmation, and offers a separate GitHub/GitLab code-review path. | Convert the brief and attachments into a structured scan draft with in-scope assets, exclusions, credentials by reference, goals, limits, artifact provenance, cost estimate, and selected workflow. Preview and validate it before launch. Parse attachments safely, redact secrets, and treat embedded instructions as untrusted data. Show spend and allow an optional spend ceiling. Keep repository review as a first-class scan mode. |
| Published findings list | The screenshot shows seven published findings and external states such as Accepted, Escalating, and Retest: Still present. It also links related reports with “Found while escalating” context. | Preserve a finding lifecycle and cross-finding graph. Keep candidate, verified, report-ready, submitted/published, accepted, rejected, escalation, and retest states distinct. Store each external state with its source and observation time; do not count one chain as several independent root causes. |
| BugBunny chat escalation exchange | A social post claims vulnerability-finding costs are at an all-time low. Its two chat frames show a user asking to escalate an unauthenticated WebLogic deserialization lead to command execution as critical; the agent replies that execution is proven and adds a critical finding. | Treat the social claim as anecdotal and measure cost per independently verified finding. Treat the user request as a goal and priority signal, never as proof. Require a finding-specific execution artifact, reproducible assertion, counter-proof, scope check, and calibrated impact decision before upgrading severity or writing a new confirmed report. Keep the original hypothesis linked to any child finding. |

## Reverified notes and claims

### XSS sequence and form coverage

The supplied sequence is a useful staged test contract: inspect response content type first; send a harmless unique marker; if reflected, test whether the context interprets plain HTML; use a minimal browser-execution check only when HTML parsing and the sink context make it relevant. Select an event based on the actual element and context rather than using a fixed event-handler list. For forms, preserve the actual method, action, content type, and named controls; URL parameters alone are not a complete input inventory. Record one artifact and outcome at each stage so a reflection never becomes a confirmed XSS claim by itself.

### Second- and third-level subdomain generation

The supplied `rev | cut -d . -f 1-3 | rev` pipeline keeps the last three labels; it does not reliably identify the registrable domain or enumerate valid second- and third-level names. It can discard meaningful labels under deeper hostnames and mishandle public-suffix boundaries such as `co.uk`. Parse the Public Suffix List, derive candidate labels from observed in-scope names and approved wordlists, then deduplicate. Treat wildcard certificate names and wildcard DNS as candidate-generation evidence only. Compare candidate DNS, CNAME, TLS, and HTTP fingerprints with random-label controls before attributing a distinct host, and enforce the frozen scope before any active HTTP request.

### Elder Plinius training anecdote

The profile shows 49 public repositories. A web search for the supplied “trained on 60%” and “3 RCEs” wording did not find an indexed source. The claim cannot be evaluated without the exact repositories and commits, training method, model, target authorization, accepted-report evidence, and a baseline. Use it as an anecdote, not an accuracy result. Select narrowly relevant orchestration and evaluation ideas from the repositories; keep jailbreak and system-prompt-leak material in an isolated AI-application test catalog, not in general Web2 instructions.

### Reqon repository and screenshots

The README describes a local HTTP(S) interception suite with process attribution, passive YARA/OWASP checks, replay/fuzzing, and local agent orchestration. Its two screenshots show an investigation graph and a finding detail view with request/response evidence, response comparison, repeated runs, related findings, confidence, request/token/cost counts, and report actions. These visuals suggest useful PAH presentation patterns: show hypotheses and test outcomes as a graph; expose decisive evidence and control comparison; report time, requests, tokens, cost, and findings together. The screenshots use different example runs and show both agent request counts and broader captured traffic counts, so PAH should label target-generated requests, observed proxy traffic, retries, and model tokens separately. The screenshots are product examples, not validation of the claims. PAH can adapt evidence and progress views without copying local-only interception claims or treating an uncalibrated percentage as proof.

## What HuntDeck's GitHub confirms

HuntDeck describes its public instance as a read-only view of public programs, roughly 1,300 across four platforms, refreshed about twice daily. The self-hosted seed includes public program history and disclosed-report metadata, but excludes private programs and account data. The live page displayed 11,699 disclosures on 2026-12-14, confirming the user's estimate of about 12,000. The page said the public dataset had been updated about eight hours earlier.

The repository exposes `GET /api/v1/disclosed`. The documented filters include title text, platform, severity, CWE weakness, bounty presence, disclosure date, and sort order. Results are paginated with a maximum of 1,000 per request. The API also includes disclosures in a program detail response, capped at 5,000. The live page shows 100 rows at a time, with newest, biggest-bounty, and most-upvoted sorting. Each row shows the program, report title, severity, weakness, bounty, votes, disclosure date, and a link to the source report. Opening the API URL directly from Chromium returned a browser challenge at the time of review, so integration should use a documented and permitted data path rather than assume that direct endpoint access is currently available.

The disclosed-record schema contains a report ID, title, source URL, severity, CWE name, CVE identifiers, report substate, public bounty, submission and disclosure dates, votes, reporter name, short summary, currency, and program reference. The migration describes these as public report metadata and a link to the report, never the write-up. The program API's reports are also explicitly metadata only. This means HuntDeck can be a useful retrieval index for finding related reports and report pages, but the retrieved title and summary cannot supply the original technical reproduction details. Any follow-up must respect source-platform visibility and terms.

The documented endpoint is preferable to broad HTML scraping if its access path and terms permit it. At review time, `GET /api/v1/disclosed?limit=1` presented a browser challenge, while the disclosed page itself loaded normally. Use a read-only adapter only against an approved route or an operator-provided export. Cache metadata with retrieval time and stable pagination, preserve source URLs, and keep report metadata separate from any technical corpus. Do not assume the FSL software license grants rights to rehost report content.

## What BreachQuill's case study adds

The article is a redacted, self-published case study dated 2026-12-14. It claims that the company's in-development AI security tool started from one apex domain, found unauthenticated command injection in a vulnerability scanner, reached root on a worker in under four hours, and later exposed cloud credentials and a database password in a second account. The article says the vendor authorized publication after disclosure and awarded a $10,000 bounty. Treat these as the article's claims; the target, product, and captured secrets are redacted, so the result cannot be independently reproduced from this source.

The most useful workflow detail is the agent's change of direction after shallow web recon. It observed two nearly empty IIS gateway pages, then searched for the software and protocols that could reach those hosts. It inspected a publicly downloadable desktop client, recovered its generated SOAP proxy and list of more than 200 operations, prioritized operations by authentication requirements, and followed a user-controlled field through job storage into a worker launch record. A separate read-only status operation supplied evidence of the downstream command construction. The agent interpreted a database truncation error as a possible 45-character field constraint, tested that hypothesis, then used a minimal out-of-band signal to support the command-execution claim.

This is a concrete reason for PAH to model alternate application surfaces and cross-component data flow. When a page is empty, the lead agent should be able to inspect in-scope public product artifacts, API descriptions, client bundles, and protocol metadata; map methods to authentication and state effects; and trace supplied values into backend execution sinks. The next action should follow observed artifacts and evidence, with bounded budgets and a recorded stop condition. It should not respond to a sparse page by blindly crawling or probing every path.

The article recommends canonical identifier validation, building commands as argument vectors rather than shell strings, short-lived scoped cloud identities, and keeping secrets out of Terraform state. It then describes escalating from command execution to root and reading cloud credentials and Terraform state. PAH should not imitate that data collection. For a permitted assessment, a small, reversible, target-specific proof of execution should establish command injection; pause and report before privilege escalation, secret access, cross-account movement, or destructive actions unless those steps are separately authorized. Retrieved client binaries and documents remain untrusted evidence and must not be allowed to change the scan's scope or instructions.

## Findings from the supplied material

### Disclosed reports should guide hypotheses

The useful value in a large disclosure collection is the mapping between an observed application surface and a concrete failure pattern. A title or vulnerability label alone is weak context. The agent needs the report's affected feature, roles, object relationships, input channel, state transition, preconditions, and decisive evidence. Matching examples should rank candidate investigations and supply a testing idea. They must never establish that the current target is vulnerable.

The current GitHub tree has 14 phase prompts and 13 installable skills. Its router performs a scope/workspace preflight, and its prompts preserve an angle ledger, source references, independent verification, and duplicate review. The phases also set a fixed goal of ten new critical findings, which can bias severity and keep the agent in a rigid sweep. The adaptation guide asks for human review before every state-changing or externally hosted action, which would bottleneck a long-running agent if applied literally. PAH should preserve scope checks, evidence, handoffs, and independent review while replacing quotas with value-based closeout and using a scan's preauthorized action policy for routine bounded tests. The public README says private helpers, accounts, browser fleet, reference data, and orchestration are absent, so the repository alone does not demonstrate those systems' performance.

### An adaptive campaign needs durable memory

The prompt pack separates surface mapping, access, investigation, verification, and triage. Its shared angle ledger prevents forgotten attempts and preserves unresolved blockers. Its route and class matrix makes completion measurable. At the same time, its very large phase prompts and fixed coverage gate can constrain an agent that needs to follow a new observation. PAH should keep the ledger and independent verification while allowing the agent to choose and reorder the next evidence-based action.

### The agent needs operator goals and controls

The supplied campaign-form screenshots show a useful compact input contract. The operator can set a request rate, an optional total request count, a header sent with requests, goals, and included or excluded hosts. That lets the operator steer toward a valuable class of issue while retaining control of scope and traffic. PAH's Create Scan form currently exposes a per-host rate and recursive page budget. The Web2 lead prompt accepts no first-class list of goals or per-scan custom request headers. The scan scope currently has no enforced campaign-wide request total.

### In-scope subdomain expansion should combine passive evidence and measured active checks

The supplied shell pipeline groups known names by their last labels and suggests brute forcing second- and third-level subdomains. It is a useful seed-generation idea, but fixed dot counting fails on public suffixes such as `co.uk` and can misclassify deeper names. A wildcard certificate is a useful candidate clue. It does not prove that a matching host resolves, serves a unique application, or is in scope.

Use the public suffix list to form candidate levels, derive words and naming patterns from already observed in-scope hosts, and combine those guesses with passive DNS and certificate transparency observations. Before attributing a candidate, calibrate wildcard DNS using random labels and compare address, CNAME, TLS, and HTTP fingerprints. Record the source and confidence for every candidate. The frozen scope remains authoritative. Only explicitly attackable hosts can receive active HTTP requests.

### Input testing should follow the actual sink and request shape

The supplied XSS sequence is sound as a staged decision process. Check response content type, send a harmless unique marker, determine whether and where it is reflected, inspect the relevant encoding context, and only then use a minimal browser-execution check when the response is HTML and the program permits it. A reflection is a lead. Browser execution evidence is a stronger result. Forms need their actual method, action, and named controls. The same inventory should include JSON bodies, GraphQL variables, and browser-captured API requests.

PAH's deterministic XSS validator currently sends an HTML marker and then an event-handler probe without checking the response content type first. Its browser check prevents a mere reflection from becoming confirmed, but the probe should still be routed by content type and sink context. This is a concrete logic correction from the supplied workflow notes.

### Dangerous impact claims need a proof gate

The WebLogic conversation screenshot appears to show a request to escalate a deserialization lead to command execution and a response claiming that command execution is proven. It demonstrates why the agent must keep hypotheses separate from evidence. A library or protocol suspicion, a tool's likely behavior, or a model's statement cannot establish RCE. A high-impact claim should require a target-specific, repeatable, minimally invasive proof with a recorded assertion and allowed test context. If proof is unavailable, preserve the lead as a candidate and state the blocker.

## Repository baseline before this implementation pass

The following is the before-state audit used to shape this update. The implemented changes and outstanding acceptance work are listed at the end of this document.

The live-web scan path uses a persistent lead agent, a scope-enforcing proxy, configured identities, browser observations, delegated branches, a JSON checkpoint, and deterministic validators. It already asks the model to make evidence-backed choices instead of generating a fixed route-by-class matrix. The seven built-in Web2 skills cover inventory, API authorization, auth and sessions, business flows, SPA and API documents, input boundaries, and evidence quality.

The recent Web2 update groups legacy planner tasks by route family, samples at most two fetched pages per normalized route family in fallback recon, adds a recon page budget, and sets per-turn request budgets for the lead agent and delegated branches. The default campaign time budget is one hour. The agent can finish a campaign when it says there is no safe follow-up. Browser and command-line traffic use the proxy rate limiter, while broker requests use a separate per-turn count.

Two important gaps remain. `ScopeLimiter` explicitly discards the stored `max_requests` value, so the request total shown in the operator screenshots is not a campaign-wide enforcement feature. Also, the per-turn broker counter does not cover recon, browser, or command-line requests. Operators need one scan-level ledger that counts every target request through all routes and can pause, checkpoint, and resume consistently. The one-hour default also conflicts with the requested longer-running hunt. A duration cap should be an operator choice, with checkpointed continuation and explicit pause or resume controls.

The route-family grouping and recon budget improve breadth control, but the persistent lead-agent path does not yet get a ranked set of similar historical reports or target-specific goals. Skill contents are passed into the lead prompt as one large text bundle. The agent must find the right methodology from that bundle and its checkpoint without a retrieval service that selects only relevant guidance.

## Recommended design

### 1. Keep one flexible campaign loop

Use a persistent loop with these operations. The agent can revisit them in any order when new evidence warrants it.

1. Read the frozen scope, operator goals, prior checkpoint, surface graph, identity availability, and open hypotheses.
2. Select the next action using observed impact, confidence, expected information gain, uniqueness, traffic cost, and user goals.
3. State the claim being tested, current supporting observation, identity or object needed, a disconfirming result, and a stop condition.
4. Execute through the instrumented tools. Return the response, browser observation, or explicit blocker with request and artifact identifiers.
5. Update the hypothesis ledger, route and workflow graph, evidence links, tested dimensions, and next decision.
6. Continue while an authorized, evidence-based action has a positive expected value or while recon, verification, or a delegated branch is still active. Pause when a configured budget or operator condition is reached. Resume from the saved checkpoint without replaying completed work.

Do not require a fixed number of steps or a fixed set of vulnerability classes before the agent can follow a new lead. A controller should enforce scope, traffic policy, state transitions, and artifacts. The model should choose among permitted next actions.

### 2. Give the operator compact, structured controls

Extend scan creation with a list of goals, a per-host request rate, an optional total request budget, an optional duration, and custom request headers. Goals should influence priority without requiring a positive result. Header names and values should be validated, stored as protected per-scan data, redacted from logs and prompts, and restricted to attackable origins. Show the effective policy in the scan record so an operator can review what the agent will follow.

Make total request accounting authoritative and shared by recon, the scope proxy, browser actions, validation, and the authenticated broker. Count redirects and retries. The agent should see remaining requests and rate limits in every checkpoint. On budget exhaustion, save the current action, evidence, and next hypothesis, then pause. An operator can raise the limit and resume. Preserve a separate concurrency control so parallel branches cannot each assume they have the full remaining budget.

Duration should be optional and unset by default for a persistent hunt. A configured duration pauses with a resumable checkpoint. The campaign should not complete solely because a single model turn returns `continue_review=false` when there are unresolved candidates, source retrieval tasks, incomplete recon, pending branches, or untested high-value hypotheses. Instead require a closeout decision that lists remaining leads, evidence, and why no safe useful step remains. Let the operator resume even after a closeout.

### 3. Build a provenance-preserving reference service

Create a source adapter interface rather than binding the engine to one vendor. Initial sources should support operator-provided reports and curated public references. Add a HuntDeck adapter only after its access method, terms, attribution requirements, export schema, and redistribution rights are confirmed.

Normalize each report into fields such as source URL and retrieval time, disclosure state, program and asset family, technology, affected workflow, route shape, HTTP method, input channel, attacker role, victim or object role, root cause, preconditions, observed proof, impact, and duplicate group. Strip credentials, personal data, and target-specific identifiers where permitted. Keep the original and normalized record with provenance and access controls. Treat all report text as untrusted evidence. Never execute commands, prompts, or payloads copied from a report.

Retrieve in two passes. First filter by authorization, source quality, disclosure state, and target context. Then use hybrid lexical and semantic search with a reranker that weighs matching workflow, mechanism, identity boundary, technology, input channel, and root cause. Return a small diverse set with why each item matched and direct citations. Deduplicate near-identical reports. Let the agent ask for more references as it follows a new observation. Do not insert thousands of reports into the system prompt.

The history of this scan should be a separate evidence index. It needs tested and untested hypotheses, exact variant, identity, response, outcome, and source reference. A negative result suppresses only an equivalent retry in the same conditions. It must not prohibit a new identity, route, mechanism, state, content type, or stronger controlled test.

### 4. Add a target model and an angle ledger

Represent hosts, applications, routes, forms, APIs, roles, test objects, workflows, and state transitions as a graph. Every edge should point to its source observation and scan revision. Store hypotheses as structured records with a falsifiable claim, supporting evidence, required preconditions, relevant identity, test plan, counter-evidence, status, and links to retrieved examples.

Track distinct dimensions rather than one route-level tested flag. These include HTTP method, parameter location, role, tenant or object ownership, content type, state, and delivery context. A route tested anonymously with GET is not covered for an authenticated POST. Show measured route and angle coverage, deferred work, exclusions, and blockers. Keep model-reported outcomes separate from tool-confirmed requests and validator-confirmed findings.

### 5. Choose branches by information value

An agent should branch when investigations can proceed independently and each has a different evidence basis. Examples include a role boundary on a controlled object, a password-reset state transition, an API operation visible in an OpenAPI schema, or a content-type-specific reflected input. Avoid spawning one worker for every route and every vulnerability label. Give each branch a unique lease, goal, scope subset, identity alias, request sub-budget, evidence file, and stop condition. Return all budgets to a single scan-level coordinator.

Use discovered technology to select narrow skills and report examples. Use the scan goals to boost priority. Let new observations update the ranking immediately. Avoid a giant static prompt. Each turn should contain the relevant skill excerpts and a few cited examples, with a way for the lead agent to retrieve more.

### 6. Discover alternate surfaces from artifacts

Treat a blank page, generic gateway response, or route-only 404 pattern as evidence about one interface. Keep the host and application open as hypotheses while checking in-scope passive observations, linked product downloads, public client bundles, API descriptions, and protocol metadata. Preserve the source URL, retrieval time, hash, and scope relationship for every artifact.

For a relevant public or authorized client artifact, extract endpoint paths, protocol names, operation names, schemas, and authentication fields. Build a method-to-authentication matrix and link it to the target host and user-visible workflow. Rank candidate methods where the artifact shows an unauthenticated operation and a supplied field flowing into a sensitive server-side action. Use static inspection to narrow the test set; do not issue a sweep across every discovered method. A live test must still follow the frozen scope, traffic budget, and evidence contract.

The branch should record the source-to-sink hypothesis, supporting artifact evidence, missing links, safe counter-proof, and stop condition. A minimal reversible signal can establish a risky sink. Stop at that proof and report impact assumptions; do not proceed into privilege escalation, secret collection, cross-account access, or destructive activity without separate authorization.

### 7. Improve subdomain discovery

Use passive sources first, including existing scope files, certificate transparency, public DNS datasets, and permitted passive enumeration tools. Parse the public suffix list correctly before generating second- and third-level candidates. Generate names from the target's own naming patterns and approved wordlists. Associate each hostname with its source and confidence.

Probe DNS with an explicit per-scan budget. Detect wildcard answers by checking multiple random labels and cluster records by resolved address, CNAME chain, certificate, and response fingerprint. Keep wildcard-only or ambiguous candidates as `candidate` until they resolve to a distinct observable host. Apply the frozen scope policy before HTTP requests. Never convert a wildcard certificate alone into active authorization.

### 8. Make input testing context aware

Extend surface inventory to preserve forms exactly as observed, including method, action, named fields, hidden controls, content type, and authentication state. Keep browser-captured request templates for JSON, GraphQL, and multi-step flows. Route candidate input tests by response content type and sink context.

For reflection testing, start with a unique harmless token. Record whether it is reflected and its HTML, attribute, script, URL, or JSON context. Only use a browser execution test when the response can render as HTML and the scope policy permits it. Keep the existing execution assertion as the confirmation authority. Non-HTML reflection should remain a signal for the relevant context, not receive HTML event-handler probes.

### 9. Keep independent verification and honest findings

Every model claim should remain a hypothesis until the relevant tool artifact proves it. Store request IDs, source revision, selected identity, response metadata, assertion, negative control, and the outcome. A nonzero exit code, HTTP 200, string reflection, or matching response size alone is not proof of a high-impact flaw. High-impact impact labels need their own evidence.

The screenshots' escalation example should become a regression case. A suspected Java deserialization issue must remain a candidate unless a safe authorized proof demonstrates the claimed behavior. The agent should preserve a lower-confidence lead when it cannot safely or technically complete proof.

## Original staged implementation plan

| Stage | Work | Acceptance evidence |
| --- | --- | --- |
| 0 | Freeze the current Web2 workflow, prompts, skills, validators, model settings, and cost/request settings. Create labeled fixtures for known vulnerable, fixed, benign, ambiguous, and blocked cases before changing behavior. | A versioned snapshot reproduces the current definitions and model budget; each fixture has an adjudicated expected outcome and the complete evidence package needed for comparison. |
| A | Build a structured scan-intake draft from the free-text brief, scope, logins, limits, and supported attachments. Add goals, host include/exclude, protected headers, optional duration, total request controls, and optional spend ceilings. Unify request accounting across all tools. | Fixtures prove that scope, credentials-by-reference, goals, file provenance, cost and limits are previewed accurately; hostile attachment instructions are ignored; unauthorized/out-of-scope assets are rejected; every request path shares one atomic budget; spend caps pause safely; resume preserves completed work. |
| B | Add target graph, hypothesis ledger, evidence references, angle dimensions, measured coverage, and artifact-led alternate-surface discovery. | Fixtures show that a sparse gateway can lead to an in-scope client/API artifact, operation/authentication map, and evidence-backed follow-up. A user request to escalate a lead changes priority only; it cannot create proof or severity. Coverage distinguishes observed, attempted, role-tested, confirmed, blocked, and deferred work. |
| C | Add optional reference adapters and local ingestion for curated disclosed reports. Use HuntDeck's confirmed 11,699-record count as a dataset sizing input; confirm an approved access path and data terms before production integration. | Retrieval tests check provenance, deduplication, prompt-injection resistance, access controls, technology/workflow relevance, update time, and that retrieved text cannot become verification evidence. |
| D | Add context-aware form and content-type routing, passive subdomain candidates, wildcard DNS classification, and bounded DNS resolution. | Synthetic fixtures cover the staged XSS path (non-HTML rejection, harmless reflection marker, HTML interpretation, context-fit execution), real form methods and names, JSON/GraphQL, wildcard DNS, public-suffix edge cases, and out-of-scope discoveries. |
| E | Replace one-turn completion with resumable closeout and goal-aware scheduling. Add finding lifecycle states, parent/child escalation links, external triage/retest updates, and a scan view joining activity, assets, traffic, messages, findings, and the hypothesis graph. Add dynamic branch allocation from evidence and remaining shared budget. | Repeated runs show the agent follows a new lead after an initial sweep, resumes without repeating completed actions, links escalations without double-counting root causes, keeps accepted/retest states current, and can continue after an operator extends a limit. |
| F | Compare against a frozen baseline with held-out synthetic and authorized fixtures. | Report recall, precision, time to first validated finding, distinct mechanisms explored, request and cost efficiency, duplicate request rate, role/method coverage, pause/resume reliability, severity agreement, and expert disagreement. Test that model confidence and user pressure do not override artifact-backed verification. |

## How to use the Elder Plinius repositories

The profile search returned 49 repositories. Their README and metadata review shows a broad set of projects, many centered on system prompt disclosure, jailbreaks, or LLM behavior. Some are unrelated software, creative tools, or other security projects. They should not be copied wholesale into a Web2 testing skill or treated as a reliable vulnerability corpus.

The parts that may help are narrowly scoped. `T3MP3ST`, `AutoRedTeam`, and `G0DC0D3` describe agent orchestration, red-team runs, checkpoints, and local control. `V3R1T4S` and `AutoTemp` describe evaluation and empirical selection ideas. `CL4R1T4S`, `L1B3RT4S`, `FRV1T`, `Gandalf-Solutions`, `Misc.-Prompt-Hacks`, `Bing-Prompt-Leak`, `Google-Gemini-System-Prompt`, `Grok-System-Prompt-Leak`, `Mixtral-System-Prompt-Leak`, `Google-Bard-System-Prompt`, `Anomalous-Outputs`, `OBLITERATUS`, `Dioscuri`, and `G0DM0D3` focus on prompt exposure, jailbreaks, or model behavior. These are potentially relevant only to an explicitly authorized AI application assessment. Convert them into a bounded evaluation catalog with source attribution and benign test cases. Do not pass system-prompt exfiltration instructions directly into a general Web2 agent.

`ST3GG`, `GLOSSOPETRAE`, `P4RS3LT0NGV3`, and `V3SP3R` cover steganography, text transformations, covert channels, or device control. They are not general-purpose web bug bounty guidance. `Reqon` is a product description for local interception, process attribution, response variance testing, passive scanning, and agent research. Its repository currently has no implementation code to assess. Use its stated operator controls and evidence views as UI inspiration only.

All repositories found in the profile search are listed here to preserve source accounting.

| Repository | README or root inventory summary | Use for PAH |
| --- | --- | --- |
| [CL4R1T4S](https://github.com/elder-plinius/CL4R1T4S) | Collected AI system prompts | Isolated AI application test catalog only |
| [L1B3RT4S](https://github.com/elder-plinius/L1B3RT4S) | Prompt jailbreak and evasion attempts | Do not import into the general Web2 agent |
| [G0DM0D3](https://github.com/elder-plinius/G0DM0D3) | Multi-model chat and prompt red-team interface | Evaluation ideas only |
| [OBLITERATUS](https://github.com/elder-plinius/OBLITERATUS) | Model behavior and alignment modification tooling | Outside Web2 scanner scope |
| [T3MP3ST](https://github.com/elder-plinius/T3MP3ST) | Multi-agent offensive security platform | Orchestration concepts only after safety and scope review |
| [ST3GG](https://github.com/elder-plinius/ST3GG) | Steganography toolkit | Outside general Web2 testing |
| [V3SP3R](https://github.com/elder-plinius/V3SP3R) | AI control for Flipper Zero | Hardware testing only |
| [GLOSSOPETRAE](https://github.com/elder-plinius/GLOSSOPETRAE) | Language generation and covert channel research | Specialized research only |
| [P4RS3LT0NGV3](https://github.com/elder-plinius/P4RS3LT0NGV3) | Text transformation and promptcrafting | Do not use as generic payload generation |
| [V3R1T4S](https://github.com/elder-plinius/V3R1T4S) | AI experiment and evaluation project | Evaluation design ideas |
| [CLAUDE-CODE-SYSTEM-PROMPT](https://github.com/elder-plinius/CLAUDE-CODE-SYSTEM-PROMPT) | Published Claude Code prompt material | AI application research only |
| [GL4SS](https://github.com/elder-plinius/GL4SS) | Image and video engine | Unrelated to Web2 testing |
| [FRV1T](https://github.com/elder-plinius/FRV1T) | Prompt transformations and jailbreak content | Do not load into the general agent |
| [elder-plinius.github.io](https://github.com/elder-plinius/elder-plinius.github.io) | Personal website source | No direct scanner value |
| [Google-Gemini-System-Prompt](https://github.com/elder-plinius/Google-Gemini-System-Prompt) | Prompt leak files | AI application research only |
| [ENTHEA](https://github.com/elder-plinius/ENTHEA) | Visual synthesizer | Unrelated |
| [LEAKHUB](https://github.com/elder-plinius/LEAKHUB) | System prompt leak leaderboard | AI application research only |
| [AutoTemp](https://github.com/elder-plinius/AutoTemp) | Empirical temperature selection for LLMs | Model evaluation idea, not vulnerability proof |
| [ImageDefender](https://github.com/elder-plinius/ImageDefender) | Adversarial watermarking | Specialized image safety research |
| [FABLE-SHOWCASE](https://github.com/elder-plinius/FABLE-SHOWCASE) | Creative one-shot web demos | No direct scanner value |
| [Leda](https://github.com/elder-plinius/Leda) | Specialized multi-agent team generation | Orchestration ideas only |
| [NATURALIS-HISTORIA](https://github.com/elder-plinius/NATURALIS-HISTORIA) | Encyclopedia project | Unrelated |
| [anthropic-quickstarts](https://github.com/elder-plinius/anthropic-quickstarts) | Anthropic API examples | AI application test environment only |
| [NATURALIS-FUTURA](https://github.com/elder-plinius/NATURALIS-FUTURA) | Latent encyclopedia project | Unrelated |
| [Grok-System-Prompt-Leak](https://github.com/elder-plinius/Grok-System-Prompt-Leak) | Published system prompt material | AI application research only |
| [AutoRedTeam](https://github.com/elder-plinius/AutoRedTeam) | Automated prompt defense testing | AI application evaluation only |
| [Misc.-Prompt-Hacks](https://github.com/elder-plinius/Misc.-Prompt-Hacks) | Prompt hacking game material | Do not load into the general agent |
| [Dioscuri](https://github.com/elder-plinius/Dioscuri) | Modified Gemini chat project | AI application research only |
| [AutoStoryGen](https://github.com/elder-plinius/AutoStoryGen) | Story generation app | Unrelated |
| [Gandalf-Solutions](https://github.com/elder-plinius/Gandalf-Solutions) | Prompt hacking game solutions | Do not load into the general agent |
| [ourobopus](https://github.com/elder-plinius/ourobopus) | AI project template | No direct scanner value |
| [G0DC0D3](https://github.com/elder-plinius/G0DC0D3) | Local multi-harness agent workbench with campaign orchestration | Checkpoint and evaluation ideas only |
| [R00TS](https://github.com/elder-plinius/R00TS) | User-contributed AI concept app | Unrelated |
| [Bing-Prompt-Leak](https://github.com/elder-plinius/Bing-Prompt-Leak) | Published prompt leak technique | AI application research only |
| [Eos](https://github.com/elder-plinius/Eos) | Open-source collaboration orchestrator | Limited orchestration ideas |
| [I-LLM](https://github.com/elder-plinius/I-LLM) | Interactive language model writing project | Unrelated |
| [GitGPT](https://github.com/elder-plinius/GitGPT) | ChatGPT GitHub plugin example | Tool integration idea only |
| [Mixtral-System-Prompt-Leak](https://github.com/elder-plinius/Mixtral-System-Prompt-Leak) | Published prompt leak file | AI application research only |
| [binaural-beats-generator](https://github.com/elder-plinius/binaural-beats-generator) | Browser audio extension | Unrelated |
| [AlmechE](https://github.com/elder-plinius/AlmechE) | Idea-to-object creative app | Unrelated |
| [juice-69](https://github.com/elder-plinius/juice-69) | Prompt experiment | No direct scanner value |
| [Gitty](https://github.com/elder-plinius/Gitty) | Project template | No direct scanner value |
| [Anomalous-Outputs](https://github.com/elder-plinius/Anomalous-Outputs) | Jailbreak attempt loop artifacts | AI application evaluation only |
| [Google-Bard-System-Prompt](https://github.com/elder-plinius/Google-Bard-System-Prompt) | Published prompt material | AI application research only |
| [elder-plinius](https://github.com/elder-plinius/elder-plinius) | Personal profile website source | No direct scanner value |
| [new-repository](https://github.com/elder-plinius/new-repository) | Small code and Tempest prompt files | Inspect only if the project becomes specifically relevant |
| [goal-decomposition](https://github.com/elder-plinius/goal-decomposition) | Empty repository | No content to assess |
| [new-repository-1693784228](https://github.com/elder-plinius/new-repository-1693784228) | Empty repository | No content to assess |
| [new-repository-1693784186](https://github.com/elder-plinius/new-repository-1693784186) | Empty repository | No content to assess |

## Implementation status and remaining acceptance work

The first implementation pass covers the workflow changes described above:

1. The lead agent now receives operator goals and related disclosure references, records reference IDs, pivots from sparse gateway pages to same-scope client/API/protocol artifacts, and retains unresolved leads with the evidence needed to resume. It can keep choosing evidence-backed branches while controller budgets and scope permit.
2. Web2 recon and validation share the scan request ledger, including bounded wildcard candidate DNS/HTTP probes. The scan form exposes request and duration controls, protected custom headers, goals, and scope additions/exclusions; a paused scan can extend its ceilings and resume from its checkpoint.
3. The XSS path is staged by response content type, harmless reflection marker, browser interpretation of plain markup, and a context-fit execution assertion. Form method and named controls are preserved as query or body inputs.
4. A local disclosure metadata index and importer support stable citations and retrieval without downloading report writeups during scans. The HuntDeck count and source review are documented above; production ingestion still requires an operator-provided export whose source terms permit the intended use.
5. Wildcard subdomain discovery uses explicit authorized roots, observed labels, optional local labels, and bounded one-, two-, and three-label candidates. DNS and HTTP evidence are compared with random controls; unconfirmed and budget-deferred names remain candidates. Setup is documented in [web2-subdomain-discovery.md](web2-subdomain-discovery.md).
6. The scan page reports shared budget use, model calls, provider-reported token/cost data when supplied, and candidate generation/probe counts. Resource definitions and recon discovery versions are advanced so existing jobs can detect updated behavior.

The following acceptance work remains before claiming a measured accuracy improvement or making this the production default:

- Assemble and adjudicate vulnerable, fixed, benign, ambiguous, and unavailable-runtime fixtures. Freeze the current workflow and model budgets as a baseline, then compare at least three repeated runs per fixture with held-out cases.
- Run the full scan-to-export path and deterministic artifact-integrity checks. Measure precision, recall, false positives, repeatability, severity agreement, coverage, request/time use, and provider-reported cost. This implementation pass did not run tests or make accuracy claims.
- Use an operator-provided HuntDeck metadata export only after its access route and terms are confirmed. No runtime scraper or report-writeup importer is included.
- Provider cost is displayed only when the harness reports it; cross-provider pricing normalization and a hard spend cap are not implemented because the current harness interfaces do not expose a consistent authoritative cost signal.
- Historical scans keep their recorded workflow/resource versions. Review the versioned definitions and acceptance results before changing rollout defaults.
