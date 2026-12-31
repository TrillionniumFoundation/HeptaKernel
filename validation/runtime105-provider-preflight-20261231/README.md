# Runtime105 provider preflight correction — 2026-12-31

## Original failure

[Run 52919358826](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/52919358826), source `3f3b5eccbcb210ed7e6414c212cddbf54201c3e3`, completed the original runtime101–105 build and a later cached runtime105 verification. Its guest step then failed in `disk_init_user_entry_runtime_provider_v1.verify` with `KeyError('physical_binding')`.

The original traceback is from provider preflight, before the runner creates its execution directory. The complete archive index contains no `entry/execution` or `entry/aggregate` path. This run adds **zero guest executions**. The qualified checkpoint and runner default adoption steps were skipped. The original workflow conclusion remains **failure**, and the original successful build reports remain `BUILT`, `runtime_qualified=false`.

The anonymous configuration proof has `physical_views`; its physical binding belongs to the encompassing paging and memory proofs. The provider incorrectly requested a separate `anonymous["physical_binding"]`. The correction compares the actual memory/paging physical bindings with the top-level physical binding and requires the paging proof's complete nested anonymous configuration to equal the memory proof's anonymous configuration.

The original composition verifier, both image bindings, native-object prefix, transport-call counts, user-entry checks and four stack limits remain in the provider. No old report is rewritten. The success-only checkpoint selector and all default-adoption qualification gates remain unchanged.

## Complete upstream artifact readback

The final [artifact 18319201391](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/52919358826/artifacts/18319201391) contains:

| Item | Bytes | SHA-256 |
| --- | ---: | --- |
| Original ZIP | 88,518,744 | `4ad92a66db99d0a34cfd59f5b163e9ebbcb86afeeb8cf2e1dc5d0cf2d7401b3e` |
| Original tar.xz | 71,779,236 | `61899e1cc6fe9975d259bc9ca329f48493b867d0e2c57c9b0a4d3118077b9970` |
| Original index | 16,739,092 | `0b87448737761311dd00f2c63220005460f5737d465ed34981b602cd87859605` |

A separate readonly reader consumed all **34,448 members / 1,159,426,413 payload bytes**. It used the unchanged strict archive visitor, checked every indexed file's bytes, size and mode, and verified the complete XZ stream and tar end. It restored no original absolute tree.

Selected original diagnostics, complete original job logs, the readonly reader and unchanged strict visitor, actual local command streams, regression sources and the readback receipt are retained in `original-diagnostics.tar.xz`. Its companion index identifies every retained file and records complete capsule byte/mode readback. The full upstream input archive remains in the original Actions artifact; this selected diagnostic capsule does not replace that full input closure.

The successful original runtime105 build report retains these values:

| Stack | Native regions | Required bytes | Configured bytes |
| --- | ---: | ---: | ---: |
| Boot | 105 | 64,912 | 65,536 |
| Fault | 105 | 16,048 | 16,384 |
| Syscall exit | 105 | 172,672 | 262,144 |
| Callback finish | 105 | 172,672 | 262,144 |

These are saved original build observations. They do not establish guest qualification or whole-Linux acceptance.

## Reproducible original-report metadata regression

`tests/fixtures/runtime105-provider-preflight-v1.tar.xz` is 320,560 bytes and preserves the complete 6,907,194-byte runtime105 report, complete 7,414,419-byte runtime104 report, and 6,651-byte original provider source. The companion JSON manifest identifies every original file and its upstream artifact. No report fields are synthesized.

Run from a source checkout:

```sh
python3 -I -S -B tests/test_disk_init_user_entry_provider_metadata_v1.py \
  --output /absolute/fresh/provider-metadata
```

The check validates the complete fixed fixture, reproduces the original KeyError, and exercises the corrected provider with the same full original report dictionaries. It checks **39 cases**: the original failure, corrected metadata projection, and 37 refusal or failure-propagation controls. Controls cover enclosing physical bindings, the nested anonymous proof, both images, all four stack status/count/capacity/budget sets, native prefixes, transport counts, build qualification fields, upstream verifier failure and source identity drift. Running this check with the original provider as its candidate fails, as expected. Original report bytes are checked again after the controls.

The composition module is an explicitly named **metadata stub** in this regression. The test does not run the original recursive image verifier, recompute stack proofs, compile HIA, call native HIA or boot guests. Audit hooks reject processes, dynamic native loading and network access. Result records state these limits and preserve `runtime_qualified=false` and `full_linux_acceptance=HOLD`.

The separate workflow patch adds this check to the existing boundary step before the full build, with exact argv, stdout, stderr and exit-status retention. Its only other changes are the step label and three source trigger paths. All 16 Bash bodies pass syntax validation; removing the three edit groups reconstructs the complete original workflow. The fresh build, actual 24-case execution, saved aggregation, qualified checkpoint and runner-only default adoption still require their own successful original checks in the next CI run.
