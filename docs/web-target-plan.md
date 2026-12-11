# Web / domain targets: research and implementation plan

Status: implementation plan. Phases 0 (target plumbing) and 1 (scope + recon) are
implemented; Phase 2 (grind loop) is implemented with known gaps; Phase 3 (proof and
evidence UI) is implemented, but stored-command replay remains open; Phase 4 supports
cookie, bearer, basic-auth, and custom-header profiles with two-role IDOR, while HAR
import and scripted login remain open; Phase 5 is not started.

Goal: let a scan target be a live web application, a domain, or a file of domains,
and let the engine keep working the target autonomously until it has several
validated findings — the model XBOW and BugBunny AI use. Source-repository scans
must keep working unchanged.

## 1. Where open·kritt is today

The target is a git checkout, everywhere:

- `backend/src/lib/constants.js` — `BUILTIN_KEYS` includes `repo_full`,
  `commit_sha`, `workspace_*`; `REPO_KINDS = ['remote', 'local']`.
- `backend/src/lib/validation.js` — `normalizeRepoRef` accepts a GitHub URL or a
  local folder; `validateScan` only builds that shape.
- `backend/src/routes/scans.js:308` — `POST /api/scans` writes `repoFull`,
  `repoKind`, `commitSha`, `repoScope`, `dependencies`, `configuration`.
- `backend/prisma/schema.prisma` — `Scan` has no target concept beyond those
  columns; PAH tables (`PahCampaign`, `PahTarget`, `PahArtifact`, `PahChain`) and
  `DefensiveReview { kind, target Json }` are the only polymorphic precedents.
- `engine/open_kritt_engine/workspace.py` — `prepare_dependency_workspace`
  always clones/links a checkout into the job workspace and writes
  `WORKSPACE.json` / `WORKSPACE.md`.
- `engine/open_kritt_engine/prompting.py` — `scan_context()` exposes only repo
  keys; patch-history helpers assume git.
- `engine/open_kritt_engine/harnesses.py` — each tool-enabled run already gets
  its own Docker network and has outbound internet, so reaching a URL needs no
  new network plumbing, but nothing enforces *which* hosts are reachable.
- `frontend/src/pages/CreateScan.jsx` — remote/local toggle plus dependency rows.
- `engine/open_kritt_engine/pah_module.py` — an autonomous state machine already
  exists (`candidate → static_signal → runtime_confirmed → production_exploitable
  → reportable → payable → submission_ready`) with the rule "every promotion
  requires an artifact". This is the right skeleton for web findings.

So the work is not "accept a URL string". It is: add a target-type layer, a
non-git workspace, a scope-enforcement layer, a reconnaissance/attack-surface
store, and a coordinator that keeps creating focused work until a budget runs out.

## 2. What XBOW does

Public sources: `xbow.com/platform`, `docs.xbow.com/console/*` (scope
configuration, define authentication, provide asset context, vulnerability
classification), HackerNotes ep. 134, `xbow.com/blog/top-1-how-xbow-did-it`.

Intake and preflight
- Target is the URL of a web app, and optionally its API. APIs alone are not
  accepted; the web app is the anchor.
- Context is optional and high-leverage: docs, API specs (OpenAPI/SOAP/endpoint
  lists), architecture notes, credentials, even full source. A "no source, no
  credentials" mode is supported.
- Authentication is configured per target: username/password (+MFA), magic link,
  social, basic, bearer. Preflight verifies connectivity, that auth works, that
  concurrent sessions are possible, and discovers domains in use.
- Scope has three states per domain: **Attackable**, **Allow visit**, **Blocked**;
  anything unlisted is blocked by default. Individual URLs can be marked
  **Auth-only** or **Blocked**. Two protection levels: Standard and Permissive.
  Discovery expands domains, but the operator's list decides what is attacked.

Autonomous loop
- Learn → Map → Coordinate → Attack → Prove → Verify.
- A coordinator does discovery and spawns objective-specific solvers; each solver
  gets an isolated attack machine. Solvers never share a browser session.
- Harness: headless Chrome over CDP, an HTTP proxy for capture and scope
  enforcement, InteractSH for out-of-band callbacks, payload hosting, and Python
  for batch payload generation. Requests carry a custom identifying header.
- Validation is deterministic where possible: XSS replayed in a real browser,
  SSRF proven by an OOB callback, open redirect by observed navigation. Anything
  not proven is labelled informational rather than reported as a vulnerability.
- Re-test after a fix replays the recorded proof.

## 3. What BugBunny AI does

Public sources: `bugbunny.ai/blog/how-to-use-bugbunny`,
`bugbunny.ai/continuous-bunny-bug-scan`, `bugbunny.ai/responsible-disclosure`,
Tracxn company profile.

- "New Audit" takes a URL or IP, optional scan notes, and optional security
  context files: HAR, OpenAPI, Postman, Burp exports, logs, configs.
- Authenticated testing is driven by the original, **unsanitized HAR** — cookies,
  auth headers, tokens and CSRF tokens are kept so the scanner can replay real
  sessions. Code review is a separate GitHub-based workflow.
- Five stages: Recon (surface + stack) → Enumerate (endpoints, params) → Exploit
  (attack paths) → Verify (confirm + dedupe) → Report (PoC).
- Continuous scans re-run roughly every 6 hours against a connected target, and
  verified fixes are proposed as patches. It advertises subdomain, endpoint and
  exposed-service discovery, adapting black-box web testing vs white-box source
  testing.
- No public documentation of its internal orchestration beyond those stages.

## 4. What to copy, and what to do differently

Copy: target-type-first intake; scope triage with default deny; authenticated
replay from HAR; an explicit learn/map/attack/verify loop; coordinator + focused
solvers; deterministic proof per vulnerability class; informational vs validated;
continuous re-test.

Do differently: open·kritt is self-hosted and open source, so it cannot lean on a
vendor's authorization checks. Scope enforcement must be in the network path
(proxy + network isolation), not in a prompt. Evidence must be stored and
replayable locally.

## 5. Design

### 5.1 Target model

New scan column `target_kind`: `repository` (default, today's behaviour), `web_app`,
`domain`, `domain_list`. Keep `repo_kind` for repository scans; for the new kinds
store `repo_kind = 'web'` (extend `REPO_KINDS`) so existing UI and engine code see
a non-git target without a nullable-column migration. `repo_full` holds the
normalized primary target (`https://app.example.com`, `example.com`), `commit_sha`
holds the sentinel `LIVE_TARGET`. A new `target_spec` JSON column holds the
structured descriptor:

```json
{ "kind": "domain_list", "entries": ["example.com", "api.example.com"],
  "start_urls": ["https://app.example.com"], "repo_full": null,
  "auth_profile": "primary" }
```

New tables (all idempotent, `database/init/036_web_targets.sql`):

- `scan_targets` — one row per host: `scan_id`, `value`, `state`
  (`candidate|attackable|visit_only|blocked`), `source`
  (`root|uploaded|discovered|manual`), `scheme`, `port`, `tech jsonb`,
  `first_seen`, `last_seen`. Unique on `(scan_id, value)`.
- `http_endpoints` — `scan_id`, `target_id`, `method`, `url`, `path`,
  `params jsonb`, `auth_required`, `content_type`, `source`, `risk_hints jsonb`,
  `first_seen`, `last_seen`. Unique on `(scan_id, target_id, method, url)`.
- `web_tasks` — the unit of work: `scan_id`, `target_id`, `endpoint_id`,
  `vuln_class`, `auth_profile`, `priority`, `state`
  (`pending|running|done|no_signal|blocked_by_scope|skipped`), `attempts`,
  `vulnerability_id`, `summary`, timestamps.
- `scan_auth_profiles` — metadata only (`label`, `kind`, `role`, `secret_ref`,
  `status`). Secret material stays in a 0600 file under `ENGINE_DATA_DIR`.

`scans.scope_policy jsonb` holds the tri-state scope, protected URLs, rate limits
and safety mode. It is copied from `CREATE` defaults and frozen once the scan
starts.

### 5.2 API and validation

- Extend `validateScan`/`normalizeRepoRef` with per-kind normalizers
  (`normalizeWebUrl`, `normalizeDomain`, `normalizeDomainList`): lowercase, punycode,
  strip credentials and fragments, allow only http/https, reject IP literals in
  the default configuration, cap 5 000 entries / 256 KB. Domain-list files are
  parsed in the browser and posted as an array — no multipart endpoint needed.
- `POST /api/scans` accepts the new shape, writes `target_kind`/`target_spec`, and
  seeds `scan_targets` rows for uploaded entries.
- `POST /api/targets/preflight`: DNS-resolve, optionally one HEAD/GET to the
  start URL, detect tech, discover likely sibling hosts, and return a suggested
  scope. It must apply the same private-IP/metadata blocklist as the engine.
- `GET /api/scans/:id/surface` and `PATCH /api/scans/:id/scope` (pre-start only)
  power the scope editor; `GET /api/scans/:id/tasks` powers progress.
- Auth-profile metadata is created with `POST /api/scans`, returned by
  `GET /api/scans/:id/surface`, and replaced as a list by
  `PUT /api/scans/:id/auth-profiles`. PAH routes are mounted at `/api/pah`,
  including `POST /api/pah/auto-promote/:scanId` and
  `GET /api/pah/auto-promote/status/:scanId`. There are no `/api/supervisor` or
  `/api/queue` routers in this application.
- `serialize.js` — `repoDisplayName` becomes target-aware; `findingSource.js`
  links to the affected URL instead of a repo blob for web findings.

### 5.3 Scope enforcement (the non-negotiable part)

A prompt-level allowlist is not enforcement. For Docker runs:

- The solver container joins an `--internal` per-job network with no default
  route. A sidecar proxy container is dual-homed (internal + external) and is the
  only egress path. It is an mitmproxy-style addon fed by the scan's
  `scope_policy`: default deny, `attackable` allowed with methods/rate limits,
  `visit_only` read-only, `blocked` rejected, `protected_urls` requiring a
  specific auth profile. It also injects the `X-Kritt-Testing` header, logs every
  request/response as evidence, enforces global and per-host RPS, resolves and
  pins IPs (DNS-rebinding guard), and blocks RFC1918/link-local/cloud-metadata
  addresses unless `allow_private` was explicitly set.
- Solver env sets `HTTP_PROXY`/`HTTPS_PROXY` and clears `NO_PROXY`. Tools that
  ignore the proxy fail closed because the network has no route out.
- Dockerless deployments (`ENGINE_DISABLE_DOCKER`, used by `alwaysdata/`) cannot
  isolate the network; there the engine-hosted proxy is the only enforcement, and
  the UI must label the scan as "reduced isolation".

Also stored per scan: authorization attestation (`authorized_by`, timestamp,
statement version) enforced as a hard pre-condition; destructive methods
(`PUT/PATCH/DELETE`) disabled in Standard mode; automatic pause when the target
starts returning 5xx or timing out at a high rate; WAF fingerprinting slows the
crawl instead of hammering it.

### 5.4 Workspace and runner

- `workspace.py`: branch on `target_kind`; `prepare_target_workspace()` writes
  `/workspace/target/TARGET.json`, `SCOPE.json`, `AUTH/` (cookie jar, headers),
  plus empty `recon/`, `evidence/`, `notes/`. No git, no checkout cache.
  `DependencyWorkspace` stays for repo scans.
- `prompting.py`: new built-in keys `target_kind`, `target_url`, `target_host`,
  `scope_policy`, `attack_surface`, `auth_profiles`, `evidence_dir`;
  `scan_context()` stops assuming git for non-repo kinds (skip patch history).
- `harnesses.py`: add `run_recon_command()` (same mounts/network/proxy as a
  harness run, fixed allowlisted binaries) and a `web` runner image selected by
  `ENGINE_WEB_RUNNER_IMAGE`, built from a new `engine/Dockerfile.web-runner`
  (Kali/Bookworm base + subfinder, dnsx, httpx, naabu, katana, ffuf, nuclei,
  arjun, Playwright/Chromium, Python). Pin all versions; no `:latest`.

### 5.5 Recon

Deterministic and engine-driven (cheap, reproducible, no model in the loop):

1. Resolve and probe entries (`dnsx`, `httpx`) into `scan_targets`.
2. Domain mode: passive subdomain enumeration (`subfinder`), optional port scan
   (`naabu`, opt-in), then HTTP probe; never brute-force DNS by default.
3. Crawl in-scope hosts (`katana` + Playwright with the auth profile), extract
   links, forms, JS endpoints, `robots.txt`, `sitemap.xml`, well-known files.
4. Discover API descriptions (`/openapi.json`, `/swagger.json`, `/api-docs`) and
   import uploaded OpenAPI/HAR/Postman context.
5. Parameter discovery (`arjun`/`ffuf`) only on endpoints already flagged as
   dynamic.
6. Normalize everything into `http_endpoints` and a compact `attack_surface`
   summary (host, endpoint count, parameters, auth requirements, tech) that fits
   in a prompt.

### 5.6 Coordinator and solvers

`engine/open_kritt_engine/web_campaign.py`, modelled on PAH's state machine:

- Phases: `learn → map → coordinate → attack → validate → report`, persisted per
  scan so a restart resumes.
- The coordinator builds tasks from `http_endpoints × vuln_class`, using heuristics:
  reflected parameters → XSS/SQLi/SSRF/open redirect; object IDs → BOLA/IDOR;
  uploads → unrestricted upload; JWT/cookie shape → auth flaws; admin paths →
  access control; API descriptions → mass assignment. It orders by expected
  impact and prior cross-scan knowledge (PAH already has cross-scan learning).
- Each wave claims `ENGINE_WEB_SOLVER_CONCURRENCY` tasks and runs one solver job
  per task: a focused objective prompt (endpoint, method, parameters, auth
  profile, class, evidence dir, tool guidance) plus the toolkit. A solver returns
  structured JSON — findings, newly discovered endpoints, dead ends — nothing
  prose-only.
- After each wave: ingest new endpoints, validate findings, update coverage, and
  re-plan. Leads are followed (open redirect → SSRF chain; IDOR → neighbouring
  objects), which is what makes it "grind" rather than run a fixed checklist.
- Stop on any of: wall-clock budget, request budget (read from proxy logs), job
  budget, coverage exhaustion, or diminishing returns (N consecutive tasks with
  no new signal). Store the reason on the scan.
- Attack methodology lives in seeded agent skills / workflow packs (web recon,
  session handling, each injection class, BOLA, business logic, PoC writing)
  rather than one giant prompt — matching the existing skill mechanism.

### 5.7 Validation and evidence

- New `validators.py`, one deterministic validator per class: browser-executed
  XSS, boolean/time-differential SQLi with a stable baseline, OAST-proven SSRF /
  blind injection via self-hosted Interactsh, observed redirect chains, canary
  file traversal, two-profile diff for IDOR, unauth-vs-auth diff for access
  control.
- Every validator emits an artifact (HTTP exchange, screenshot/DOM proof, OAST
  callback, differential table) into `pah_artifacts` with a SHA-256 and a file
  under the scan's `evidence/` directory. No artifact, no finding — reuse PAH's
  promotion gate, promoting to `runtime_confirmed`.
- Unproven signals are stored as informational leads, not vulnerabilities.
- Dedupe on `(host, endpoint, parameter, class, root cause)` before insert; reuse
  the existing severity ranker for ordering.

### 5.8 Frontend

- `CreateScan.jsx`: target-type selector (Repository / Web app / Domain / Domain
  list); per-type fields; "Check target" runs preflight and shows reachability,
  auth status, discovered hosts and endpoint count; scope editor with the
  three-state triage; auth card (HAR upload, cookie header, basic/bearer, role
  label); budget; Standard/Permissive; authorization attestation.
- Scan detail: phase, hosts/endpoints/tasks, live task table, budget bar,
  pause/resume/stop.
- New "Attack surface" tab: host triage, endpoint table with parameters and
  linked findings, coverage.
- Vulnerability page: evidence viewer (request/response, screenshot, OAST
  callback, replay as curl), affected host/endpoint.

## 6. Phases

**Phase 0 — target plumbing (implemented).** Migration 036; `target_kind`/`target_spec`;
validators; create-scan fields; `prepare_target_workspace`; prompt keys. Delivered:
`database/init/036_web_targets.sql`, `normalizeWebTarget*` in
`backend/src/lib/constants.js`, web branches in `validateScan`, target fields on
`Scan`/`serializeScan`, a target-type picker in `CreateScan.jsx`, and
`prepare_scan_workspace`/`prepare_target_workspace` in the engine, which write
`TARGET.json` plus `recon/`, `evidence/`, `notes/` and skip checkout prewarming.
Acceptance: a `web_app` scan reaches the harness with `TARGET.json` and does no
git work; repository scans follow the unchanged path. The web runner image is
deferred to Phase 1, when recon starts sending traffic.

**Phase 1 — scope + recon (partially implemented).** Delivered: `scope_policy` plus
`scan_targets`/`http_endpoints` (migration 037), `POST /api/targets/preflight`
(DNS-only, blocks private/loopback/metadata ranges), `GET /api/scans/:id/surface`
and `PATCH /api/scans/:id/scope` (pre-start only), a three-state default-deny
policy in `backend/src/lib/webScope.js`, and an engine egress proxy
(`scope_proxy.py`) that enforces `SCOPE.json` on CONNECT and plain HTTP, logs
attempts to `evidence/scope.jsonl`, and applies global request + per-host rate
limits. Recon (`recon.py`) runs pinned subfinder/dnsx/httpx/naabu/katana/nuclei
with fixed argv against attackable hosts only and ingests discovered hosts as
`candidate` targets; missing tools are skipped, never faked. `Dockerfile.web-runner`
bundles those tools with pinned tags. Tests: `backend/test/webScope.test.js`,
`backend/test/targets.test.js`, `engine/tests/test_web_scope.py`.
Docker isolation: tool-enabled runs now join an `--internal` per-job network with
no default route, and a dual-homed scope-proxy sidecar is the only egress path.
If the sidecar cannot start, the run fails closed. Dockerless deployments still
rely on proxy env vars only and should be treated as reduced isolation.
Scope editing is wired into `CreateScan.jsx` (tri-state hosts, preflight check,
mode and request limits) and the Attack surface panel in `ScanDetail.jsx` shows
hosts, endpoints and campaign tasks and allows triage until the scan starts.
Acceptance: an out-of-scope host is rejected at the proxy and the attempt is
logged (verified in tests); discovered hosts appear in the surface tab.

**Phase 2 — grind loop (partially implemented).** Delivered: migration 038,
`backend/src/lib/webWorkflows.js` plus a target-aware workflow choice in the create-scan
form — picking *Web target — autonomous* (sentinel `__auto_web__`, or a scan created
without a workflow) resolves to a 2-step web workflow written per target. The workflow
name is derived from the primary host (`Web target — app.example.com — autonomous`,
`+N` for multi-host lists); the same host reuses its workflow on later scans and a
different host never inherits it. The live-target form also has a **Target workflow**
picker: auto (create or reuse this target's workflow) or any existing target-specific
workflow, with the resolved name shown before launch.
`web_campaign.py` (deterministic endpoint x class planner, budget/diminishing-return
rules, solver JSON schema/prompt, payload normalization), `scan targets`-aware DB
methods, a worker campaign loop that runs one bounded wave at a time, ingests new
endpoints as candidates, stores findings, and records the stop reason on the scan;
`GET /api/scans/:id/tasks`; and campaign/task progress in the Attack surface panel.
Campaign depth (implemented): short class methodology guidance in every solver
prompt, root-cause dedupe keyed on class + path + parameter + title (persisted in
campaign counters), leads that turn an open redirect into an SSRF task and an IDOR
into an access-control task, and a target-health check that stops the campaign with
`target_degraded` when a wave is mostly 5xx.
Still open: seeded agent-skill methodology packs, richer lead chains, request-aware
wall-clock estimates, and end-to-end verification against a local vulnerable app.
Acceptance: against a local vulnerable app (Juice Shop/DVWA in Docker) the scan
produces multiple validated classes, follows a lead, and stops on budget with a
recorded reason (not yet verified end-to-end).

**Phase 3 — proof (implemented).** `web_validators.py` replays a
finding before it is stored: open redirects are confirmed from a real `Location`,
SQLi from a stable boolean response differential, traversal from a passwd-like canary,
SSRF from an out-of-band callback, XSS from a real browser execution, and access
control/BOLA from profile replay. Validators only target attackable hosts and send
their replay requests through the same scope proxy. Each outcome writes
`evidence/validators/task-<id>-<class>.json` and the artifact path is stored on the
vulnerability alongside `confidence` and `validation`.

Out-of-band proof: `oast.py` runs a threaded HTTP callback listener in the engine and
hands each SSRF/blind-injection attempt a unique `/oast/<token>` URL. A hit within the
timeout turns the finding into confirmed evidence with the request method, path and
headers. `KRITT_OAST_BASE_URL` must be an address the target can reach (for a
Dockerised target use `http://host.docker.internal:7373`); otherwise only loopback
works, the listener can be disabled with `KRITT_OAST_DISABLED=1`, and without a
callback the finding stays a signal.

Browser proof: when Playwright and Chromium are available the XSS validator loads the
injected URL in a headless page and confirms only if the payload actually executes
(via a dialog/`alert` hook or a DOM marker). Without a browser, reflected XSS remains
`signal`, never confirmed.

Access-control proof: profile headers from `web_auth.py` are replayed against the
same request. A cross-role IDOR/BOLA is confirmed only when two distinct role profiles
each receive a `200` with identical bodies; anything else stays inconclusive.

PAH promotion: a confirmed web finding is promoted to `runtime_confirmed` only from
`candidate` or `static_signal`, so a rejection cannot be silently overwritten.
`promote_web_finding()` stores a `captured` `web_validation` artifact after the
deterministic validator has confirmed the observation. The validation outcome and the
artifact's capture status are recorded separately. It records the validator method and status,
captured requests, assertion, and a manifest hash. It does not execute a shell replay
command and does not claim a process exit code or stdout/stderr hashes. The curl shown
in the UI is a suggested request command, not a replay that has already run.
Evidence UI (implemented): `GET /api/scans/:id/evidence` returns verified
`runtime_execution` artifacts and captured `web_validation` artifacts with the decisive assertion, confidence,
suggested request command, request records and hashes; `ScanEvidencePanel` in `ScanDetail.jsx`
renders them for live scans and links each artifact back to its finding, including a
truncated response-body snapshot (`body_preview`, 1,200 chars) for each replay request
plus a link back to the finding.
Still open: Interactsh protocol parity, verified replay of stored proofs, and browser
coverage when the runner image lacks Chromium.
Acceptance: no finding without an artifact; replaying a stored proof reproduces it
(partially verified in tests, not end-to-end against a live app).

**Phase 4 — auth depth (partially implemented).** Cookie, bearer, basic-auth, and
custom-header profiles are supported per scan, with a role label used for two-profile
IDOR replay. Secrets are never stored in Postgres or returned by the API: migration 039
keeps only `label/kind/role/secret_ref/status`. An operator must place the secret JSON
file on the engine host under `ENGINE_DATA_DIR/auth-profiles/<scan_id>/<secret_ref>`;
the engine reads it and checks its permissions. There is no API file-writing flow or
encryption layer. The create-scan form has an auth-profile editor that submits
label/kind/role/secret filename only (never a secret value), and the Attack surface
panel shows each profile's status, role and filename — no UI ever renders a secret.
Profiles can be edited after creation while the scan is pending or queued via
`PUT /api/scans/:id/auth-profiles`; rows are matched by profile ID so a label can be
renamed without replacing the profile, and its status is preserved if the label is the
only change. Changing credential metadata resets status; omitted profiles are deleted.
The update is frozen once the scan starts.
Still open: HAR import, optional scripted
login with TOTP, applying profile headers to recon and solver requests (today only
validator replay uses them), and self-hosted Interactsh protocol compatibility.
Acceptance: an authenticated scan reaches a logged-in-only endpoint and a cross-role
IDOR is proven with two profiles (validator path verified in tests, not end-to-end).

**Phase 5 — continuous + re-test.** Scheduling (recurring scans), re-run of
stored proofs after a fix, diff of new vs known endpoints. Acceptance: a fixed
finding flips to verified-fixed, a new endpoint creates tasks on the next run.

Phase 0–1 is the smallest honest slice. Without Phase 1's proxy, shipping Phase 2
would mean an autonomous agent with unfiltered internet access — unacceptable for
a security tool.

## 7. Risks and open questions

- **Legal/authorization.** Self-hosted means we cannot verify ownership; keep the
  attestation, default-deny scope, request logging, and prominent documentation.
  Consider optional DNS-TXT ownership proof for domains.
- **Prompt injection from target content.** Pages, JS and API responses are
  untrusted input. Keep egress allowlisted, never expose credentials in prompts,
  and keep the Markdown renderer escaping report text.
- **Cost.** Grinding is token-hungry; budgets and per-class caps are product
  requirements, not polish.
- **False positives.** Only deterministic proof should reach the findings list.
- **Scope bypass.** A proxy is only as good as the container isolation; the
  dockerless path is weaker and must be disclosed in the UI.
- **Tool licensing/maintenance.** ProjectDiscovery and Kali tooling need pinned
  versions and licence review before bundling.
- **Open:** should a scan support repo + URL together (white-box correlation)?
  API-spec-only targets? Mobile/cloud scope? Per-tenant concurrency limits?
