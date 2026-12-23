# Native time64 readonly aliases — 2026-12-23

The previously published 1,728 physical-root model vectors now have complete
native execution and independent saved replay. Each call gives both readonly
views one actual allocation and gives the mutable output a separate allocation.
The final campaign binds 92 project inputs and 39 tool files and passes every
expected return and complete before/after buffer comparison.

| HIA export | Calls | Success | EINVAL | EOVERFLOW |
| --- | ---: | ---: | ---: | ---: |
| `native_linux_timespec64_compare_v1` | 432 | 106 | 326 | 0 |
| `native_linux_timespec64_add_safe_v1` | 432 | 76 | 356 | 0 |
| `native_linux_timespec64_add_v1` | 432 | 172 | 216 | 44 |
| `native_linux_timespec64_sub_v1` | 432 | 170 | 216 | 46 |
| **Total** | **1,728** | **524** | **1,114** | **90** |

Coverage contains 80 full-shape exact aliases, 784 full-shape partial aliases
and 864 wrong-shape cases. The runner checks 898,560 physical before/after bytes,
including guards and output bytes outside the writable view. It retains every
allocation address, logical-view mapping and all six ABI pointer/length words.
All advertised views, including empty and wrong-shape views, remain resident.

The 24 pure-data observer controls pass. Separate saved replay rechecks all
1,728 calls with zero new subject calls, library loads, HIA compilations,
decoders, admission-gate calls or subprocesses. A second retained replay blocks
the execution APIs and records zero attempted API calls and execution audit
events. Synthetic control addresses receive no native-call credit.

## Actual execution accounting

The final run records four subject compiler invocations, two Core gate compiler
invocations, two native gate calls, four linker invocations, six symbol-inspector
invocations and two decoders. Eight CDLL events comprise two gate loads, two
process-symbol handles, two build-time subject loads and two sealed subject
loads. The actual target functions return 1,728 times from 1,728 attempts.

An earlier attempt completed 864 values calls before refusing the arithmetic
library: recycling a `/proc/self/fd/5` pathname had returned an earlier loader
handle. Keeping both sealed library contexts alive throughout the complete run
fixed the lifetime issue. The subsequent CLI campaign and the final frozen
source campaign each pass 1,728 calls. All three campaigns remain archived;
their 4,320 historical calls are not counted as 4,320 distinct final cases.
The original pure-data control expectation failure is also retained.

The implementation and complete contract are in
[`docs/native-linux-time64-readonly-alias-native.md`](../../docs/native-linux-time64-readonly-alias-native.md).
The HIA functions and their ABIs are unchanged by this increment.

## Evidence files

| File | Contents |
| --- | --- |
| `raw-evidence.tar.xz` | All three native campaigns, complete source/tool snapshots, actual observations and journals, original streams, controls and saved replays |
| `manifest.json` | All 1,234 member hashes, sizes and modes, complete execution accounting and publication identities |
| `original-qualification-summary.json` | Original capture summary, including its original compression identity |
| `native-report.json` | Inspection copy of the final native report with its original canonical paths |
| `saved-replay-report.json` | Separate saved replay result |
| `audit-replay-report.json` | Replay result with execution APIs blocked and audited |
| `controls.log` | Final 24-control stdout/stderr log |
| `integration-evidence.tar.xz` | Make/CI source snapshots, original wrapper failure, successful controls/replay through Make and native-target dry run |
| `integration-report.json` | Exact integration scope and path-filter checks |

The published native capsule is **3,900,484 bytes**, SHA-256
`403995ec91e839f47af9c40e137d1f771a2ee048e27d8730793f340c057c62af`.
It retains all **1,234 regular files and 119,101,128 payload bytes**. Publication
uses a larger compression dictionary than the original 11,614,368-byte capture.
The complete uncompressed tar stream is byte-identical; its SHA-256 is
`6c30fa7127d599f3aee392f01e72f0a13e9ce95e655d6a87918284e13a8af75b`.
Every member hash and mode was independently checked against the original
manifest before publication. No history or observation was removed.

The integration capsule has 37 regular files, 34,467 payload bytes and 6,664
compressed bytes, SHA-256
`11b1779f7ecadf2daad64ad016112897295cd47637de06c0f66e4262791123da`.
All member bytes and modes were compared with their original files.

## Make and CI integration

The shared Make fragment provides:

- `check-linux-time64-alias-controls`: thirteen unchanged physical-model tests
  and the 24 new observer controls.
- `qualify-linux-time64-alias`: fresh builds and the complete native campaign.
- `verify-linux-time64-alias`: saved replay with no new execution.

Every target records its exact arguments, working directory, stdout, stderr and
exit code in fresh directories. The controls and replay were actually executed
through Make with spaces in the output path. The native target was checked by
Make dry run; its actual native evidence comes from the retained original CLI
campaign and is not repeated for the wrapper.

The first isolated Make model invocation exposed an import-path assumption in
the unchanged published model suite. A small isolated entry wrapper supplies
the explicit project test path. The corrected model and observer suites pass,
and the first failed invocation remains in the integration capsule.

The existing time64 workflow now has an independent readonly-alias job. Both
push and pull-request filters cover all 92 native input paths. Workflow and
shell syntax checks pass; a successful GitHub Actions conclusion is not claimed
by these local results.

This increment qualifies resident-buffer alias behavior under the existing
Disjoint contract. Output ownership remains exclusive. Byte guards do not
protect against reads, and fault handling, SMP, syscalls, guest execution and
default-runtime integration remain outside this campaign. Full Linux
acceptance remains **HOLD**.
