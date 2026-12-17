# One saved-data CI review of per-CPU comparison snapshots

## Current state

This package is SOURCE_ONLY. The collector and workflow are staged as `.py.in` and `.yml.in`. Neither was parsed by Python/YAML tooling, imported, executed, activated or dispatched during preparation. No model, compiler, linker, native entry or repository ref was changed.

`ACTUAL_BINDING = None` stops before source/evidence byte reads, output creation and child startup. The module's existing `ROOT` expression still resolves its own path. Two exact root reviews must be supplied by a separately reviewed literal binding; their identities are currently absent.

- Collector: `tools/check_linux_percpu_counter_compare_saved_review_ci.py.in`, Git `bf1ad29619fd1ef10e3e82f496c9a2ec4ad5d9c0`, 48411 bytes, SHA256 `60071a6bca81e2caba1cc94a1e7a3dbdc6843dc585eaaa3301a9b21cf14f9933`.
- Workflow: `.github/workflows/linux-percpu-counter-compare-saved-review.yml.in`, Git `5ff9505805e09bf182b4647333c4c2ddbeb6abe6`, 6773 bytes, SHA256 `c361f34816b6f71032226ddd0fbdc49bacbe6c26b7a47cfbdbccc272782b0ea6`.

The sole future child is `tools/review_linux_percpu_counter_compare_saved.py`, exact Git `0ab67babea5ec3368a79e3e7968b92094d789294`. It is the already frozen saved-data reviewer, not the original model campaign. Its actual descriptor is `e7d92818dc185f25136fe9e9af760f6b78bc567e`; its unbound source is `bee9162b86b0611dc43b1beeb4e866c581784968`, independently reviewed in `c2f001dd8395b12794688254c8d5b3fdb3b00a45`. The bound source still declares the active path above; its staged `_bound.py.in` filename must not be substituted into that runtime contract.

## Reused process and I/O framework

The complete source derives from reviewed SUM collector `8facf8d2880943e1249edfde1dd402399b5c63ab` and workflow `77ad6749cc6cd103128859d9f1801dd04fa184ad`. Six complete source patches and eight workflow patches reconstruct both files in either direction. The relation includes every before/after byte span.

Ten complete I/O definitions remain byte-identical. `archive` changes only its component schema. `run_saved_reviewer` changes only two invocation receipt schema strings. The existing process uses the same Python executable with `-I -S -B`, empty PATH, `LC_ALL=C`, `PYTHONHASHSEED=0`, a 2,400-second timeout and five-second progress observations. There is one `Popen` site and no retry. Timeout cleanup kills and waits for this original Python child; it does not create or claim to kill a process group.

The collector never invokes the original HIA parser, model, fixture module, author, compiler, linker, emitted object, library, provider or guest. It does not recalculate the comparison arithmetic. It checks the exact saved review report, full checked-record bytes, original identities, counts, scope fields and process receipts.

## Two pending root review gates

| Role | Required path | Fixed schema |
|---|---|---|
| Full unbound source review | `validation/linux-percpu-counter-compare-saved-review-8180/root-source-review.json` | `heptakernel.linux-percpu-counter-compare-saved-review-root-source-review.v1` |
| Exact actual binding review | `validation/linux-percpu-counter-compare-saved-bound-8180/root-binding-review.json` | `heptakernel.linux-percpu-counter-compare-saved-review-root-binding-review.v1` |

Both must have `STATIC_SOURCE_REVIEW_PASS` and an empty `blocking_findings` list. The source review must bind the exact bee916 candidate and c2f independent peer. The binding review must bind exact 0ab67, bee916, e7d928, the actual source-root receipt and c2f. Only their complete bytes/SHA256/Git identities may fill the single `ACTUAL_BINDING` dictionary. No identity or successful future result is invented in this package.

The existing COMPARE catalog is the unbound `6c4648d308f813b132540af0a7ef3ca00b27f1b0`. Its 29 original CI source mappings and bee916 identity are checked as that actual interface. It is not treated as the SUM bound catalog and no nonexistent additional-static or raw-evidence catalog fields are assumed. The actual descriptor and six explicit raw evidence roles are checked separately.

## Complete original evidence and child interface

The fixed original model run is 50062842565, job 154337855690, source `d4128f288f4be9fa0cad981fafe18a7062bed661`, attempt 1. Its recorded result contains 2,207 ordinary returns and six pre-entry refusals: 2,213 saved records and 4,426 ordered ledger events. These facts come from existing immutable reports; no new run was performed.

The six original files are `api-run.json`, `api-jobs.json`, `api-artifacts.json`, `job.log`, `archive-manifest.json` and `evidence.tar.gz.b64`, under `validation/linux-percpu-counter-compare-source-model-ci-50062842565/`. All six were read completely and hashed during preparation, totaling 3,115,267 bytes. The four original log exports were reconstructed as ordinary data and matched whole original bytes. The outer model gzip is 1,081,026 bytes, expanding to 4,945,920 tar bytes with 64 regular members and 4,895,570 payload bytes. Every member identity and mode 0600 was checked, including all 29 source snapshots and all 25 model source copies. The inner case trace was not decompressed or numerically reviewed.

The parent requires child schema `heptakernel.linux-percpu-counter-compare-saved-data-review.v1` and status `SAVED_DATA_NUMERIC_REVIEW_PASS`. It binds `original_model_receipt`, `original_CI_receipt`, all 29 original sources, all six raw evidence identities and the original complete archive. `saved_data.original_summary_recomputed` must equal the entire `actual.saved_statistics` container, not its counters submap.

The child must report 2,213 complete checked records and the full 4,426-event ledger identity. Its stdout must contain 22 actual 100-record progress messages followed by one final message bound to the complete report. The parent preserves both child files and all streams as raw bytes. It never reconstructs an original JSON report from its parsed representation.

## Derived input and artifact counts

| Source or result group | Count |
|---|---:|
| Original successful model CI sources |29|
| Bound child, actual descriptor, original catalog and independent unbound peer |4|
| Pending root source and binding reviews |2|
| Collector and workflow |2|
| **Total CI sources after binding** |**37**|
| Six original raw evidence copies |6|
| Two original child output files |2|
| Original stdout and stderr |2|
| Original invocation start and result |2|
| New CI parent receipt |1|
| **Complete success archive members** |**50**|

Before the new CI receipt there are 49 members. The expected map is built from the initially verified source, evidence, stream, invocation and child bytes. The resulting 50-member archive must exactly equal that map plus the serialized parent receipt, including mode 0600. The path layout lists every role; it is a prediction from the source contract, not an actual output inventory.

Thirty-five source identities and six evidence identities are already known: 41 files totaling 3,972,592 bytes. The two root identities remain unknown. Together with the seven future output identities, nine of the 50 archive member identities are pending. Final total payload, compressed size, encoded log size and actual result remain null. The complete success output directory would contain the 50 run members plus `evidence.tar.gz` and `archive-manifest.json`; no actual outer ZIP member count is claimed.

## Unchanged bounds and failure behavior

| Limit | Value |
|---|---:|
| Child timeout |2,400 seconds|
| Workflow timeout |45 minutes|
| Regular files per archive inventory |96|
| Each member and compressed archive |64 MiB|
| Total regular member payload |128 MiB|
| Total base64 log export characters |24 MiB|
| Log part size |4,096 characters|

The original 2,000,000-step/depth32 model limits remain untouched because the model is never called here. The actual encoded size of all four exports is checked before the first FILE marker. The exports are the full new archive, its manifest, the new parent receipt and the complete original child report.

Full input and snapshot bytes, original child streams, invocations and both child outputs are reread. The parent compares the archive with the initial expected map and rereads all outputs after publication. Final writes, reads and summary printing remain under the original failure closure. Failed final export removes the unverified parent PASS while retaining historical child/archive bytes and a protected export-failure receipt. Original child failures are preserved, never promoted.

The unchanged workflow is limited to pushes on `codex/hia-shared-vm-8180`, its 43 exact source/evidence paths, read-only repository permissions, pinned checkout/setup/upload actions, Python3.12, clean HEAD checks before and after, no credential persistence and `cancel-in-progress:false`. The artifact upload runs with `always()` and retains the original `if-no-files-found: warn` behavior. It has no schedule, pull-request, main-branch or manual-dispatch trigger.

## Qualification boundary

No new numerical result, child report, parent report or CI result exists from this source preparation. Future saved-data success would qualify only the retained finite ordinary-bytearray transcript. Route1 continues to require a genuine raw precise sum; its zero result is not equality. Original C signed-overflow/abs-MIN target equivalence, real count/batch/CPU observations, caller selection, locks, atomicity, migration and publication remain open or false. `full_linux_acceptance` remains `HOLD`.
