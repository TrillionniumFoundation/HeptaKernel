# Runtime98: partial observations and an incomplete matrix

The exact source `ecdaed28fe709ce37977edf7c6cd151a414c8ec8` **failed** the complete GitHub Actions job. This directory preserves the original failed run, including useful partial results; it does not qualify runtime98 or replace the accepted runtime87 evidence.

- [Run 49304974248](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49304974248), attempt 1.
- [Job 151707777196](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49304974248/job/151707777196).
- Source tree: `17d6a82bec36474199d43280bbded15acb322d31`.
- Job: 2026-12-14 **14:09:06–16:54:07 UTC**, completed/failure.
- Aggregate step 29: **14:33:18–16:50:16 UTC**, completed/failure.
- The configured limit was 180 minutes. The log reports a Python exception and make exit 2, not a timeout.

## First observed failure

At **16:49:53.6094852 UTC**, `tests/test_disk_init_pages_start_runtime_binding.py:92` raised:

```text
KeyError: 'paging_reload_arguments_site'
make: *** [tools/disk_init_runtime.mk:607: test-disk-init-pages-start-binding] Error 1
```

The complete source and log agree on the immediate cause. The test tried to construct its static binding-control inventory using a removed direct-reload assembly label. The current image instead calls `native_disk_init_paging_activate`; its real argument and return labels are `paging_activate_arguments_site` and `paging_activate_call_return`.

The production binding path already follows `pages_start_alias_binding → paging_binding → paging_activate_binding`. The latter explicitly excludes the obsolete direct paging-reload and PIC call sites. This failure therefore identifies stale test inventory, and supplies no evidence of a guest behavior failure or of acceptance by the failing binding campaign. Its required 62 controls did not finish.

GNU make waited for the already running context-start target. That target printed PASS at **16:50:16.0102744 UTC**, then the aggregate step exited 2. The subsequent positional-provider qualification and final coordinated receipt steps were skipped. No final complete-runtime receipt was emitted.

The separately prepared repair `d0817c061b4731b4d5e08ffee429af78b8c746b2` changes only those two test references to the actual coordinator. It retains every control label and the strict total of 62, every source/image readback, and every production gate and fixed stack budget. That repair was **only statically reviewed** when this evidence was prepared; it does not change this failed run's result.

## Exact requested-target accounting

`matrix-targets.json` enumerates all 97 unique targets from the two literal `runtime_make` commands and maps their exact Make recipes to the original log.

| Result within aggregate step 29 | Targets |
|---|---:|
| Final PASS JSON observed | 41 |
| Failed stale-symbol inventory | 1 |
| No target command/PASS observed; no execution credit | 55 |
| Total requested | 97 |

The serial cache target is included in these 97. The subsequent make call requested the other 96 with `--output-sync=target -j2`. Independent targets such as boot-memory, fstat and pure model campaigns completed before several earlier listed targets because of their dependency graph; neither alphabetical nor command-list position is used to invent a completion boundary.

For each completed target, the inventory records the exact source recipe, command log line and final PASS JSON. For the 55 unobserved targets it gives the full names and source paths. These include later runtime, read-only, process, timer, usercopy, owned descriptor/I/O and ioctl guest campaigns. Absence of their command/receipt receives no credit. A partial result for one target is not substituted for any of them.

GNU make's grouped-output timestamps generally mark **log emission**, not process start. The cache invocation was separate and serial: its command appears at **14:36:25.3588723**, its final PASS at **15:41:03.9665029**, an observed interval of **3,878.6076306 seconds** (64 minutes 38.6076306 seconds). It reports zero QEMU boots and runtime qualification false.

## Useful partial results, kept source-bound

The original log contains the following completed observations. Each exact JSON text, log line and timestamp is retained in `json-observations.json`; a selected subset is in `partial-observations.json`. These entries are not added to unrelated historical counts.

| Campaign | Observed result |
|---|---|
| Corrected bounded NONBLOCK guest workload | PASS; **4 boots / 148 actual syscalls**, GETFL 36, SETFL 12, 640 sidecar bytes compared |
| NONBLOCK ordinary host campaign | PASS; owner entries 36,486, original router calls 16,396, 604 Linux fixtures, 27 compiled controls, zero guests |
| Callback-finish binding | PASS; 53 rejection controls, 98 linked objects, normal-completion peak 2,464 |
| Fault-publish binding | PASS; 49 rejection controls, 97 linked objects |
| Full syscall/exit static proof v4 campaign | PASS; **88** rejection controls; maximum 55,984; required **172,048 ≤ 262,144** bytes |
| Fault static proof v2 campaign | PASS; **59** rejection controls; maximum 3,984; required **16,048 ≤ 16,384** bytes |
| Context-start retained binding | PASS; 44 rejection controls; historical 84-object layer with 83 preserved predecessors |

The NONBLOCK observation is the first completed runtime evidence for the corrected real-capacity fixture in this exact source. It verifies the bounded four-boot workload, including the added legal truncate before append; it does not qualify the complete runtime98 matrix. The static binding and stack campaigns report zero native subject/guest executions and retain their original fixed budgets.

The earlier preflight reports a 98-object image and all static graph bindings, boot stack requirement 65,344/65,536, fault 16,048/16,384 and syscall/exit 172,048/262,144. Its explicit status is `BUILT_AND_STATICALLY_BOUND`, with zero runtime-image executions and runtime qualification false. It is distinct from the later 148 observed NONBLOCK syscalls.

Earlier workflow steps, including pinned compiler reproduction and other ext2/bridge/Linux-reference campaigns, have their original step statuses and logs retained. This directory does not sum repeated compiler, host or guest summaries into a new overall execution count.

## Retained identities and readback scope

The complete decoded original job log is **298,839 UTF-8 bytes**:

```text
124caaa74b76625f3b1fbb1675f00cf7c786e4ac79bf59e2f518da854c5ee964
```

The two Actions artifacts were successfully finalized. Their API metadata agrees with the original uploader's byte counts, IDs and SHA-256 values:

| Artifact | Exact bytes | SHA-256 |
|---|---:|---|
| [16784346527: complete runtime evidence](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49304974248/artifacts/16784346527) | 1,610,752,955 | `8c36f6c299fe48cd7541f1d0f90c690b55e4fe211cae5b2a5c44e8faa513872b` |
| [16760531827: qualified QEMU](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49304974248/artifacts/16760531827) | 24,526,686 | `d28f8e3dee50e2beefe977d383769469eb36d173aa209b1b394d96cb616adfb2` |

This evidence preparation **did not download, extract or execute archive members**. The archive identities are API/uploader observations, not an independent archive-byte or member replay. The log's 266 complete JSON observations retain their exact raw JSON strings, including full-width integers; normalized parsed values must not replace those raw texts for identity comparisons.

`source-bindings.json` binds the complete source files actually read for this diagnosis by Git blob, UTF-8 size and SHA-256. The manifest binds every other retained evidence file. This commit adds logs/JSON/Markdown only and performs zero new native or guest executions.

**Runtime98 remains unqualified. Full HIA rewrite completion is false and full Linux acceptance remains HOLD.**
