# Compare counter snapshots: original source-model CI template

This package prepares one bounded CI invocation of the frozen ordinary-bytearray compare campaign. It is **source only**, staged as `.py.in` and `.yml.in`. **ROOT_REVIEW_BINDING now pins the actual root campaign review** `58f6662a86119ac6bbb9fd1e845fd35c2213c8f9`. The missing-binding refusal remains intact. This package has not executed its runner or workflow. No workflow is activated or dispatched by this package.

The final candidate runner is `f2c7605912a4041630156b04667073ba6c54a5eb`; the inactive workflow is `6c10b9a1c8bbfa3a01011179c36fa2636d4a9981`. They derive by complete literal replacement from the reviewed SUM runner `2b15298406db1105531f08a0c908d7da1f78dceb` and workflow `8807a70b036602cb97269dd2a1aa0cdd39b8926c`.

## Fixed campaign and completed root source binding

The only future child is `tools/check_linux_percpu_counter_compare_source.py`, Git `041c1b1e5fc370d2d3848a24a3bf88fed916edcb`, using the unchanged original `17640f77dd5ccaeb1a67042ca2006145cf1b286d` model. Its independent campaign review is `4efb924e41ccc715eb9caff63db4d911de98c102`.

The actual root review is retained at `validation/linux-percpu-counter-compare-model-source-8180/root-review.json`: Git `58f6662a86119ac6bbb9fd1e845fd35c2213c8f9`, 21,688 bytes, SHA256 `ae3dc792b0bbf08aae7b9c66e7bbeca878ca925040483efc724d871142592598`. Its schema is `heptakernel.linux-percpu-counter-compare-campaign-root-review.v1`, status is `STATIC_SOURCE_REVIEW_PASS`, and its `candidate` identity is the original `041c1b1e5fc370d2d3848a24a3bf88fed916edcb` driver. The only change from pending runner `e6343a5ef0350a38223035c9a02dd95265863e6d` is this complete `ROOT_REVIEW_BINDING` dictionary literal. The source-input function retains its complete root-byte and candidate checks. No function, original input, profile or limit changed.

The module's original `Path(__file__).resolve()` obtains its source location; the None gate precedes source/evidence byte reading and output/child work, rather than claiming that no path resolution occurs at import time.

## Complete source and artifact accounting

The file sets were derived from the original compare driver and its frozen source table:

| Role | Count | Known bytes |
| --- | ---: | ---: |
| Original model inputs, including the driver | 25 | 558,508 |
| Independent campaign review | 1 | 14,118 |
| Root campaign review | 1 | 21,688 |
| Bound runner and unchanged workflow | 2 | 44,851 |
| Complete CI source inputs | **29** | **639,165** |

All 27 fixed dependency/review files are bound by full bytes, SHA256 and Git identity. The actual root file has been read completely and checked against the supplied identity. The bound runner is 39,256 bytes, 447 bytes larger than the pending source, and the workflow remains 5,595 bytes. The complete total is therefore 558,508 + 14,118 + 21,688 + 39,256 + 5,595 = 639,165 bytes. Baseline runner/workflow and their SUM peer/root reviews are source-derivation references; they are not added to the future compare CI runtime input table.

A successful original model directory contains 30 files: 25 input snapshots, `case-inventory.json`, `cases.jsonl.gz`, `attempt-ledger.jsonl`, `trace-record-index.json`, and `report.json`. The driver explicitly writes these files as mode 0600. The CI wrapper preserves those exact modes.

The success archive has **64 regular members**:

```text
30 model files
29 CI input snapshots
 2 original stdout/stderr streams
 2 original invocation receipts
 1 CI report
=64 complete regular members
```

The first 63 members are compared to their previously verified identities before the CI PASS report is written. After archiving, all 64 identities and modes must equal that same baseline plus the exact newly written CI report. Every original input, stream, receipt, model report and archive member is read again through the final export boundary. Failure archives preserve actual partial files and are not falsely required to have the success count.

## Original process and limits

The runner retains ten complete I/O and transport functions byte for byte. The process function differs only in its two component-specific invocation schema strings. The archive function changes only its schema label. Main changes only the three count literals and the component-specific export-failure schema; its original failure and final-readback flow remains intact.

The only future child uses the same fixed command shape:

```text
sys.executable -I -S -B EXACT_ROOT/tools/check_linux_percpu_counter_compare_source.py
  --root EXACT_ROOT --output FRESH_RUN/model
```

Its environment remains `PATH=""`, `LC_ALL=C`, and `PYTHONHASHSEED=0`. It has the original 2,400-second deadline. Progress forwarding reads a complete prefix measured on the same open descriptor, so normal appends are allowed; full stream files are checked after completion.

Timeout or exception cleanup calls `kill()` and `wait()` on **this original Python child**. It does not create or stop a process group. It does not cancel another job.

| Bound | Preserved value |
| --- | ---: |
| Original source-model per-entry steps | 2,000,000 |
| Original source-model call depth | 32 |
| Ordinary campaign maximum | 3,000 |
| One child deadline | 2,400 seconds |
| Job deadline | 45 minutes |
| Archive regular members | 96 maximum |
| One member or compressed archive | 64 MiB maximum |
| Complete uncompressed member inventory | 128 MiB maximum |
| Total exported base64 characters | 24 MiB maximum |
| Each logged base64 part | 4,096 characters |

The complete real encoded export size is measured before any FILE or PART marker is emitted. Exceeding an existing cap remains a failure, with the complete artifact and original failure observations retained where the original I/O path permits. No cap is raised on a guessed compression ratio.

## Parent checks, not a second numerical campaign

The parent reads the actual original report and uses its ordinary-case count, requiring a positive value at or below 3,000. It does not impose the static plan count as an observed result. The frozen recipe's **2,207 ordinary cases plus six pre-entry alias refusals** remains a plan until an actual original driver report exists.

The parent checks the original report's source/parser observations: four functions, 27 blocks, 121 statements, nine local call sites and zero imports. These are requirements on a later saved original parser observation, not new parser results produced here. It requires exactly one original parser call and zero private export calls.

The parent checks that actual source entries/returns and the six pre-entry refusals remain distinct, that every original row and attempt ledger entry was saved, and that complete source/artifact readbacks were reported. It preserves the original report bytes and its fifty-case progress stream.

It does **not** recompute the low32 unsigned product, signed wrapped difference or magnitude, strict rough threshold, S64_MIN fallback, or complete signed64 result ordering. It checks the frozen source/report identities and explicit boundaries: actual CPU and batch observations, actual precise-sum fallback, target-C signed overflow and abs-MIN equivalence all remain unqualified; route1's zero placeholder is not claimed equality.

No HIA parser, model, arithmetic oracle, source author, compiler, linker, library, provider or target runs in the parent except the one explicitly fixed original Python campaign child. No native target or guest is invoked.

## Workflow scope and original-byte transport

Only a push on `codex/hia-shared-vm-8180` and one of the exact 29 source paths can match the future active workflow. It retains `contents: read`, `persist-credentials: false`, `cancel-in-progress: false`, Ubuntu24.04 and Python3.12. It has no PR, schedule or workflow_dispatch trigger.

The original action commits remain fixed: checkout `d23441a48e516b6c34aea4fa41551a30e30af803`, setup-python `a26af69be951a213d495a4c3e4e4022e16d87065`, upload-artifact `ea165f8d65b6e75b540449e92b4886f43607fa02`.

The workflow checks clean tracked HEAD equality with GITHUB_SHA, hashes the complete wrapper bytes against their HEAD Git blob, and executes those same bytes. It repeats the original tracked-source checks after the attempt and uploads the complete output directory on success or failure.

The unchanged export mechanism preserves four original byte sequences when present: `evidence.tar.gz`, `archive-manifest.json`, `run/report.json`, and `run/model/report.json`. The fixed marker labels are `HEPTAKERNEL_PERCPU_COUNTER_COMPARE_MODEL_FILE_V1` and `HEPTAKERNEL_PERCPU_COUNTER_COMPARE_MODEL_PART_V1`. Original JSON is not reserialized as a substitute for the saved report.

## Source provenance and preparation limits

The complete relation records the original eight source-block replacements, one final root-binding literal replacement, and three workflow-block replacements. All forward and inverse transformations are checked as text and complete byte identities. Ten I/O definitions remain exact, and the retained process/archive/main inverses are recorded separately.

A first generic workflow reverse-count check encountered the same new component label inside the independently replaced path filter; it was resolved by representing the tail as one unique complete block with its six literal substitutions. The original SUM peer's exact repository path was subsequently read from its original ready and corrected in new ancestry metadata before freeze. These were preparation bookkeeping corrections; no candidate, fixture, parser, model or CI was executed.

The actual root source review is now bound. Actual model and CI reports, counts, artifact inventory and independent CI source review are still pending. The original pending source and delivery bytes are retained separately as history. No source parser, Python AST, fixture, model, runner, compiler, linker or CI was executed while preparing either version. The package writes no refs and claims no new live counter, kernel, C-target or runtime qualification.
