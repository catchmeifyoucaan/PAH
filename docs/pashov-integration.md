# Pashov skill integration

OpenKritt vendors the Pashov Auditor, X-Ray, and Fizz packs from the pinned
revision in [`manifest.json`](../backend/src/resources/pashov/manifest.json).
The upstream license and version details are in the same resource directory.
The adapter `SKILL.md` files stay short so every PAH task does not pay the token
cost of loading a full upstream playbook. Each full upstream `SKILL.md`, its
references, scripts, and templates are stored alongside the adapter and copied
into the scan workspace. The agent can read the relevant files when needed.

## Where each pack runs

- **X-Ray** runs during PAH intake/context building. It contributes prioritized
  entry points, invariants, integrations, git hotspots, temporal risks, and
  documentation gaps to the normal PAH output schema.
- **Solidity Auditor** runs during PAH vulnerability discovery for Solidity,
  EVM, and Vyper repositories. PAH already creates parallel surface tasks, so
  Auditor guidance is applied to each assigned surface instead of creating a
  second nested agent tree.
- **Fizz** is available for explicit invariant or fuzz-harness work. It is not
  selected by default because ordinary PAH scans should not generate fuzz
  artifacts for every surface.

The workflow prompt and its JSON schema control the output. Pashov material is
methodology and supporting files; it cannot promote a finding past PAH
verification or the ordered post-processing gates. The full upstream skill may
describe shell commands, interactive checkpoints, or report files that do not
fit the current executor; the adapter constrains those steps to tools and
outputs the executor supports.

## PAH discovery passes

`pah-full-audit` defaults to three vulnerability-discovery passes. Set
`configuration.pah_loop_passes` to `1`, `2`, or `3` to change the bound. PAH
finishes every branch in a pass before scheduling the next one. Later passes
receive a compact list of earlier hypotheses as untrusted coverage context.
The queue stops after a completed pass adds no new file/line/type/summary
signature, or after the configured maximum. It keeps the newest record for each
signature for downstream verification, so repeated discoveries do not create
duplicate verification jobs. An incomplete pass blocks subsequent passes and
records no successful completion for those passes.

Loop pass count, stop reason, source revision, and exact selected resource
contents are carried into scan findings/snapshots so a result can be traced to
the workflow and pack versions used for that scan. The general `repeat_runs`
setting remains a separate engine feature; it is not the PAH multi-pass control.

## Refreshing the upstream packs

1. Select a reviewed upstream commit and record the exact repository revision.
2. Copy the three complete pack directories and matching MIT license into
   `backend/src/resources/pashov/`.
3. Update each version and the commit in `manifest.json`, then confirm the
   adapter paths still match the upstream files.
4. Update `NOTICE.md` and verify the workspace materializer preserves paths,
   executable bits, and file hashes.
5. Run the normal backend migration so existing databases gain `pack_files`;
   backend startup then installs the pinned managed resource versions. Existing
   scans retain their snapshotted resource contents.
