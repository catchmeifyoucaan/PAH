# Scope, coverage, and persistence for defensive source review

Research checked 18 November 2026. This is a follow-up to the [competitive research and roadmap](competitive-research.md).

## What XBOW and BugBunny document

| Question | Public evidence | Application to open·kritt |
| --- | --- | --- |
| Who decides what is in scope? | XBOW documents a configuration check, proposed scope rules, operator review, and default blocking for unapproved domains. It describes settings and deterministic enforcement as distinct from free-text context. BugBunny asks the operator to supply a target, authorization, and applicable constraints. [XBOW scope](https://docs.xbow.com/console/reference/scope-configuration/) · [XBOW safety](https://docs.xbow.com/console/get-started/trust-and-safety/) · [BugBunny walkthrough](https://bugbunny.ai/blog/how-to-use-bugbunny) | Freeze the repository, full Git commit, include paths, exclude paths, and resource limits in a versioned manifest. Evaluate membership before reading a blob. Give operators a preview and an independently generated receipt. |
| What happens when a run cannot continue? | XBOW documents pauses for changed conditions or disruptions and operator controls to stop, pause, or resume. Its run guide says scope cannot be changed after launch. BugBunny surfaces an estimated duration and budget behavior before launch. Its guide says the team typically starts a new independent run when a result falls short. Its published cost distribution covers completed scans in a particular month. These sources give limited evidence about typical duration on comparable targets. [XBOW run guide](https://docs.xbow.com/console/how-to/run-assessment/) · [XBOW quickstart](https://docs.xbow.com/console/get-started/console-quickstart/) · [BugBunny walkthrough](https://bugbunny.ai/blog/how-to-use-bugbunny) · [BugBunny pricing analysis](https://bugbunny.ai/blog/pay-as-you-go-security-scanning) | Report a partial result with the work that remains and the reason it stopped. Keep work eligible for review until it is reviewed, blocked, or deferred with an explicit reason. A retry should have an explicit scope and budget. |
| How can the operator tell what happened? | XBOW documents assessment reports, action traces, coverage information, and configuration audit events. BugBunny describes a final report containing evidence and a verification stage. The products’ public material describes observable behavior and claims. [XBOW reports](https://docs.xbow.com/console/reference/reports/) · [XBOW trust and safety](https://docs.xbow.com/console/get-started/trust-and-safety/) · [BugBunny walkthrough](https://bugbunny.ai/blog/how-to-use-bugbunny) | Record the approved policy digest, immutable source identity, delivered files, explicit exclusions, and reasons for any omissions. For a later source-review system, link human decisions to the exact source and the review batch that produced them. |
| How is depth measured? | XBOW publishes benchmark results and describes using frozen project versions for model evaluation. BugBunny publishes case outcomes and a CVE index. These are different datasets and outcomes. [XBOW benchmark methodology](https://xbow.com/blog/benchmarks) · [XBOW fall 2026 evaluation](https://xbow.com/blog/top-ai-models-for-offensive-security-fall-2026) · [BugBunny disclosures](https://bugbunny.ai/hall-of-fame) | Track missed labeled issues on a held-out source cohort and the fraction of approved files reviewed. Keep elapsed time and cost as separate metrics. Compare like-for-like outcomes before claiming improved depth. |

## Design for review that goes deeper

The current Create Scan form stores `repo_scope` as a string for workflow prompts. The job workspace receives a checkout and any configured dependencies. A file described as excluded in a prompt can still be present in that workspace. The new scope command instead builds a separate input directly from a fixed Git tree. [Current scope validation](../backend/src/lib/validation.js) · [Current workspace preparation](../engine/open_kritt_engine/workspace.py) · [Scope command](../scripts/review-scope.mjs)

1. **Approve an exact input.** Resolve the operator-selected local repository and commit, show the allowed file inventory, and make exclusions win over includes. A future approval record should bind the scope digest to the approving identity. Changing the revision, paths, or limits changes the digest. [NIST rules of engagement](https://csrc.nist.gov/glossary/term/rules_of_engagement)
2. **Make progress inspectable.** For defensive source review, assign only approved files to a stable review batch. Record batch outcomes such as `queued`, `reviewed`, `needs_context`, and `blocked` against the input digest. Preserve the distinction between a file receiving a review and a review detecting an issue. A request for additional context can be surfaced with the omitted path or reason for the operator to assess.
3. **Give a run an explicit finish condition.** A source review can finish when its approved file batches have reached a terminal disposition. If the budget expires, a reviewer cancels, or data is missing, show results with uncovered work explicitly marked. A subsequent pass can continue from recorded unresolved work on the same input digest. Changed scope should have a separate approval and receipt.
4. **Compare breadth, time, and outcomes.** On pinned owned repositories, compare a single pass and a bounded follow-up pass under the same budget. Track approved files reviewed, bytes reviewed, labeled recall, reviewer minutes per accepted finding, duplicate burden, and partial runs. A confidence claim requires independent labels and holdout results. [Paired scorecard](competitive-research.md#run-the-offline-scorecard)

| Measure | Acceptance criterion |
| --- | --- |
| Scope compliance | Zero out-of-scope source contents in emitted artifacts, including when paths overlap, working files change, and denied paths share a prefix with approved paths. |
| Input reproducibility | The same commit and normalized policy yield the same scope digest and file inventory. Each bundled file records the Git object ID and SHA-256 of its original bytes. |
| Coverage accounting | Count approved, explicitly excluded, delivered, and omitted files. Distinguish file count, file size, total size, missing object, and unavailable text. Each omitted item contributes a reason. |
| Persistence after interruption | A later review consumer should retain recorded decisions and show the outstanding batches for the same input. An interrupted review contributes to the partial-run metric. |
| Review yield | Use the existing 10× stretch target of one tenth of the reviewer minutes per accepted, distinct issue. Preserve labeled recall within the proposed margin and report provider cost and p90 time. |

## Use the scoped review command

Save a JSON manifest alongside the checkout or supply an absolute local path. Replace the example revision with the full commit ID for the checkout and list the directories or files the reviewer may receive. Relative repository paths resolve from the manifest's directory.

```json
{
  "schemaVersion": 1,
  "repository": "./my-checkout",
  "revision": "0123456789abcdef0123456789abcdef01234567",
  "include": ["src/auth", "tests/auth"],
  "exclude": ["tests/auth/private-fixtures"],
  "limits": { "files": 200, "fileBytes": 131072, "totalBytes": 2097152 }
}
```

From the open·kritt checkout, generate the inventory first. To produce a file containing the selected text, use `--bundle`.

```bash
./kritt review-scope scope.json > scope-receipt.json
./kritt review-scope scope.json --bundle > review-source.json
./kritt review-scope scope.json --bundle --batch 2 > review-source-2.json
```

On Windows, `node scripts/kritt.mjs review-scope scope.json` is also available. Selectors are literal repository-relative files or directory prefixes separated by `/`. The command enumerates the matching Git tree entries and applies exclusions and limits before reading any file contents. Symlinks and submodule entries are omitted. An inventory reads metadata, while a bundle emits UTF-8 text from the selected regular blobs. Git protocols and lazy fetching are disabled. The command uses no model account or scan stack.

Limits apply to each batch. Every receipt lists all available batches with file and byte counts, and defaults to delivering batch 1. Request another batch using the same manifest. Compare `scopeSha256` for the approved policy and `planSha256` for the resulting file allocation, which can change if missing local Git objects become available. `complete` indicates that the selected batch delivered the entire scoped inventory for the selected mode. `partial` identifies other batches, omissions, or unmatched selectors. `empty` indicates that nothing remains after the rules are applied. The receipt accounts for bytes selected against the limits, including any file that later fails the text check. A bundle is a local source-review artifact. The **Create Scan** form continues to treat `repo_scope` as prompt guidance.
