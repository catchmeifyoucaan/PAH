# Target-first defensive reviews

This document records an inactive prototype. The UI, CLI command, and queue described below were available in the prototype preview. The normal application starts with the Scans workflow.

- **Repository Review** accepts a registered local Git checkout or a GitHub `owner/repository`. The optional ref defaults to `HEAD` and is resolved to a commit. Local review uses committed files. It inventories the first bounded scope batch, categorizes source, tests, configuration, and documentation, and reports additional batches and omitted entries. The report describes the inventory and suggests what a maintainer should examine.
- **Application Evidence Review** accepts an application or API URL. The URL identifies the asset. While evidence is missing, attach an OpenAPI or Swagger JSON document, configuration JSON, or a prior report, then resume. Content is evaluated as supplied metadata. The review does not contact the application.
- **Review a Fix** starts from the link on a finding or from an issue title. Attach a unified diff and, optionally, a CI record such as `{"revision":"<full commit ID>","checks":[{"name":"Unit tests","status":"passed"}]}`. The report distinguishes imported check status from maintainer acceptance.

Intake, inventory, review, evidence checks, and reporting are saved to PostgreSQL. Pause and resume preserve completed work. An in-progress stage can settle after pausing. If a worker is interrupted, another worker may reclaim the unfinished stage when its lease expires. Failed or interrupted model requests may leave a conservative token reservation charged to the review. JSON exports contain checkpoints, evidence metadata, and partial results. Source bodies, API specifications, and patch contents are not retained in the review record.

The local review mode requires no provider account. For optional model-generated review questions, set `OPEN_KRITT_REVIEW_OPENAI_API_KEY` or `OPEN_KRITT_REVIEW_ANTHROPIC_API_KEY` on the backend, then select the provider and model ID. These calls use metadata with no tool access. Private repositories can use `OPEN_KRITT_REVIEW_GITHUB_TOKEN` with read access. In Compose, recreate the backend after changing these environment settings. Local repositories are read from `LOCAL_REPOS_PATH`.

For a native backend, set `OPEN_KRITT_REVIEW_CODEX_LOGIN=1` on the same machine and user account where `codex login status` shows a ChatGPT sign-in. Then choose **ChatGPT (Codex)** in Reviews. This profile uses `gpt-6-luna` at medium reasoning effort. The backend invokes the official Codex CLI with the existing sign-in; it does not copy or export the account credentials. Codex reports token usage after each call. The Reviews token budget checks its reservation before calling the CLI and records the actual usage afterward.

## CLI

Use `node scripts/kritt.mjs` in place of `./kritt` on Windows. Set `OPEN_KRITT_API_URL` if the API is not at `http://127.0.0.1:3002`.

```bash
./kritt review options
./kritt review create target.json
./kritt review show REVIEW_ID
./kritt review add REVIEW_ID evidence.json
./kritt review resume REVIEW_ID
./kritt review export REVIEW_ID
```

A minimal repository target is `{"kind":"repository","source":"local","repository":"my-project"}`. A minimal web target is `{"kind":"web","url":"https://example.com"}`. A fix uses `{"kind":"fix","findingId":"42"}` or `{"kind":"fix","title":"Issue title"}`. Optional input fields include `include`, `exclude`, `budgetSeconds`, `budgetTokens`, `modelProvider`, `model`, and `artifacts`. An artifact has `type`, `name`, and string `content`.

## Autonomy evaluation

Freeze a held-out set of local snapshots and supplied artifacts. Pin repository refs before comparing runs. Use the same target JSON, model, time budget, and token budget for both variants. For fix cases, provide the issue title directly so the baseline can run without the application database. Test Sol, Astra, Opus, and Fable only where the corresponding provider is available. Record actual cost, reviewer time, unplanned interventions, and whether an injected restart recovered. Keep controlled fixture results separate from real provider results.

```bash
node scripts/review-autonomy.mjs baseline target.json > baseline.json
./kritt review create target.json
./kritt review export REVIEW_ID > checkpointed.json
node scripts/review-autonomy.mjs blind pairs.json > blinded.json
node scripts/review-autonomy.mjs score pairs.json grades.json
```

The baseline uses the same evidence logic in one process and makes one model attempt. The `pairs.json` document uses `schemaVersion: 1` and a `pairs` array. Each pair includes `caseId`, `model` (use `local` for the deterministic profile), `expertMinutes`, `budgetUsd`, and `single-pass` and `checkpointed` entries. Each entry includes `file`, `costUsd`, `reviewerMinutes`, `interventions`, and `restartRecovered` (`null` if not tested). Paths are relative to the manifest. Blind reviewers receive the case ID, output status, and evidence brief, without the assigned variant or model. Record one grade per blinded ID as `{ "id": "…", "accepted": true, "falseCompletion": false, "evidenceQuality": 0.9 }` in a `schemaVersion: 1` document with a `grades` array.

The scorer reports verified completion without intervention, incomplete runs, false completion, evidence quality, restart recovery, and the reviewer time and cost per accepted review. The 10× researcher-efficiency target requires real paired measurements and independent maintainer grading.
