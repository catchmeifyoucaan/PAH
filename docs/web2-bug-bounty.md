# Web2 bug bounty scans

Open·kritt keeps live Web2 scans target-first: enter a web app, domain, or domain list and start the hunt. Auto selection uses one shared Web target workflow v4. Its four displayed stages describe the campaign, while the live campaign engine schedules recon, lead-agent turns, delegated branches, validation, and reporting directly. Target URLs and scope are read from each scan's runtime files. Earlier host-specific managed workflows are hidden from new-scan selection; scans already using them retain their recorded workflow.

## Target-aware defaults

- Live web targets use the autonomous Web target workflow, the Web2 evidence-quality post-script, and Web2-compatible severity rankers. Repository scans keep their selected repository profile. A Web3 PAH ranker or post-script submitted for a Web2 scan is rejected.
- Web2 repository scans and live Web2 scans select the managed Web2 skill pack by default. The operator can remove individual skills or clear the pack. API clients that omit the skill field also receive the pack; an explicit empty list disables it.
- Stale managed resources are excluded from new-scan selection. A content change to an in-use managed skill or post-script preserves the old row, marks it stale, and creates a versioned managed row for new scans. Scans already referencing the old ID keep that content. Custom resources are preserved.
- Resource provenance includes target profile, manager, resource version, source revision, content hash, and stale state. The hash is used to distinguish an unchanged managed resource from a user edit; edited content is not silently overwritten.

## Web2 skill pack

The managed skill pack covers surface and workflow inventory; API object, function, and property authorization; authentication and sessions; business-flow state transitions; SPA, GraphQL, and API-document discovery; bounded input/server-side checks; and evidence/report quality. The pack is installed as individual skills so the operator can tailor it to a scan.

The three Web2 post-scripts assess evidence quality, impact/authorization, and report readiness. The evidence-quality script is the default for live Web2 scans. These post-scripts add conservative triage; they do not independently establish that a vulnerability exists.

The pack is an Open·kritt methodology, not an OWASP checklist port. Its upstream references are pinned in each skill and in `sourceRevision`: [OWASP WSTG v4.2](https://wstg.owasp.org/v4.2/), [OWASP API Security Top 10 2023](https://api-security.owasp.org/editions/2023/en/0x11-t10/), and [OWASP ASVS 5.0.0](https://github.com/OWASP/ASVS/tree/v5.0.0). The [OWASP Business Logic Abuse Top 10 2025](https://owasp.org/projects/top-10-for-business-logic-abuse?tab=top10) is an incubator taxonomy, so it is treated as supplemental idea generation, not a complete or authoritative test standard. WSTG also cautions that application-specific business-logic issues need contextual reasoning and are not reliably found by generic scanners alone.

## PAH proof and coverage

Web2 evidence uses `proofType: web` and captured `web_validation` artifacts from deterministic HTTP validators. It never uses a Foundry fork, Solidity runtime, or fabricated command exit status. Captured traffic is not described as replayed traffic. A production-path gate links a captured validator result to an operator attestation and an in-scope target URL. Reportability and payability gates are separate, require program evidence and explicit operator attestation, and retain their linked artifacts. The UI labels these artifacts as HTTP capture or operator-attested evidence.

For live web scans, PAH campaign and coverage endpoints derive targets from discovered HTTP routes/operations and their queued tasks. Coverage includes attackable versus skipped scope, task state, configured roles and tested roles, surface kinds, linked findings, and per-gate evidence counts. Solidity campaigns continue to use their existing contract-target and Foundry-evidence model.

## Authorized fixture benchmark

Run the synthetic benchmark from the repository root:

```powershell
python scripts/web2-authorized-fixture-benchmark.py
```

The fixture uses fake hostnames but maps every HTTP request directly to a temporary `127.0.0.1` server. It does not resolve those fake hostnames or contact any external target. It checks route/task planning, multiple role pairs, scope exclusions, incomplete authentication visibility, cookie login behavior, deterministic positive/negative validator cases, and repeated verdict agreement.

The current fixture run reports:

| Measure | Result |
| --- | ---: |
| Attackable fixture routes with planned work | 12/12 (100%) |
| Expected role pairs planned | 9/9 (100%) |
| Expected route/class pairs planned | 17/17 (100%) |
| Tasks for out-of-scope targets | 0 |
| Known positive validator cases confirmed | 2/3 |
| SQL differential retained as a signal | 1/1 |
| Negative controls wrongly confirmed | 0/2 |
| Repeated validator verdict agreement | 100% |
| Incomplete authentication surfaced | auditor profile |

These numbers describe a small synthetic planner/validator fixture, not live-target accuracy or a full scan. The SQL differential remains a signal because response-size differences alone are insufficient proof. The role-boundary case uses an explicit marker from a controlled object. The benchmark does not exercise Open·kritt browser automation, SSO, OTP/mailbox retrieval, real authorization policy, byte-identical HTTP replay, or an automated business-logic proof. Those require additional authorized fixtures before the metrics can support broader claims.

## Bounded live discovery

Recursive fallback discovery fetches up to 250 pages per recon run by default, sampling at most two pages from a route family and 80 per host. The scan records skipped pages as deferred work. Katana uses one crawl level, two requests per second, and a 60-second process timeout. The lead agent can make up to 60 scoped broker requests per turn, and each delegated branch up to 30. A campaign time budget defaults to one hour. These are independent limits; browser and command-line traffic through the scope proxy is rate-limited but is not covered by the broker request counter. Adjust the page budget in scan scope settings, or set the `ENGINE_WEB_*` defaults in `.env` for later turns.
