# Native HIA 64-bit sorting qualification

The implementation and public replay entry are published in commit `774d210b0d05b2cbb7955ca430dd8548df9fb412`. This evidence records the same frozen source and actual native campaign.

| Recorded observation | Count |
| --- | ---: |
| Ordinary correct HIA calls | 4,336 |
| Correct HIA calls at inaccessible page boundaries | 32 |
| Correct HIA calls, total | 4,368 |
| Original Linux C reference calls in user space | 4,112 |
| Actual compiled incorrect HIA controls | 3 |
| Source inputs bound to the native acquisition | 54 |

Both exports have a 7,408-byte entry-inclusive peak and require 26,320 bytes under the unchanged 65,536-byte ordinary stack policy. Public Make saved replay passes with four static decoder processes, four actual execution-refusal probes, and zero new subject, Linux-reference or compiler calls. The CPython audit hook constrains this trusted replay path; it is not a sandbox for hostile Python programs.

## Files and integrity

`evidence.tar.xz` contains 261 logical files as 137 deduplicated objects plus its full path manifest. Logical size is 12,124,351 bytes; unique content size is 6,903,789 bytes. Archive size is 2,303,612 bytes and its SHA-256 is:

```text
a79f61262572ba0d3e4819d05c6eaba780be9f66f9c8bffbf614c847e2760366
```

`manifest.json` records every original path, byte count, SHA-256, Git object and content object. Its SHA-256 is `1040426a18118da4ba2bea814c74b0d298e4be2d50258570a06563cc3aa84c91`. Four system tools remain explicitly pinned prerequisites. The original core/disjoint compiler inputs, complete compiler/link outputs, whole-buffer and protected-page observations, incorrect-control objects, acquisition source snapshots and terminal receipts are retained.

The archive producer compares every member and every retained original. `root-artifact-review.json` records a separate complete byte comparison, including all 54 acquisition source inputs. `independent-source-review.json` records a separate read-only source review. These two reviews perform zero new native or compiler calls.

The archive stores objects under `objects/<sha256>` and maps them to their original paths in the manifest. It does not automatically restore files or relocate reports. The public saved replay requires the original qualified paths and pinned system tools; a fresh checkout can instead run a new acquisition.

## Preserved failures and field clarification

The first saved replay failed because its guard admitted the static decoder's subprocess event but rejected Python 3.14's paired POSIX spawn event. The original acquisition source remains frozen. The separate public replay driver verifies the same evidence while accepting the exact paired decoder events and refusing all four prohibited execution probes.

Two packaging attempts are also preserved: the launcher rejected an oversized argv before executing the producer, and the first producer incorrectly treated a historical pre-staging helper identity as a claim about the current file. The corrected producer distinguishes historical records from the qualified acquisition dependency closure and retains the old helper bytes.

The frozen Linux source-lock field `kernel_source_executed=false` is imprecise. **Original Linux `lib/sort.c` did execute as a user-space reference in 4,112 calls.** No Linux guest or kernel-mode execution occurred. Both the root artifact review and the independent source review state this distinction explicitly.

## Scope

The HIA exports sort exclusive resident byte-view regions containing 64-bit little-endian integers. General comparator callbacks, arbitrary records, caller-supplied swaps, scheduling and concurrent callers are separate work. Default-kernel adoption is false, guest calls are zero, and full Linux rewrite acceptance remains **HOLD**.
