# Native HIA old-timeval conversion — 2026-12-23

The new ordinary HIA export
`native_linux_ns_to_kernel_old_timeval_v1(raw:u64, output:mutbuf)` converts the
complete signed64 nanosecond domain into the 16-byte x86-64 LP64 old-timeval
layout. Its final native campaign passes **4,116 actual HIA calls** and a separate
saved replay of all 4,116 observations. The implementation is
[`src/linux_timeval64_values_v1.hepta`](../../src/linux_timeval64_values_v1.hepta);
the contract and arithmetic argument are in
[`docs/native-linux-timeval64-values-v1.md`](../../docs/native-linux-timeval64-values-v1.md).

| Layer | Observed result |
| --- | --- |
| Deterministic author | Generated HIA, ABI and Linux lock match the checked outputs |
| Mathematical model | Ten tests pass across 2,058 vectors: 1,799 conversions and 259 shape refusals |
| Actual HIA source interpretation | Ten tests pass, with 15 witnessed semantic mutants, 197 seconds-divider cases and 164 microseconds-divider cases |
| Pinned Linux C helpers | The two exact function bodies compile under an LP64 wrapping-C shim; all 1,799 valid conversions match the independent integer model |
| Native compilation | Two byte-identical 6,024-byte HIA objects, one admitted export, no imports or relocations |
| Standalone stack | 11,632 bytes under the unchanged 65,536-byte policy |
| Actual HIA execution | All 2,058 cases at two alignments: 4,116 returns, one subject-library load, 396,494 complete root/guard bytes compared |
| Independent saved replay | 4,116 observations rechecked; zero new subject calls, library loads, compilers or decoders |
| Shared observer/receipt controls | 17 observer and 25 replay controls pass |
| Ordinary loader controls | Original twelve controls and a new valid one-export fixture pass: 13 total |

The 259 bad-shape cases are an explicit HIA adapter contract and are excluded
from the compiled Linux helper comparison. The reference run performs no live
Linux clock syscall and adds no HIA-call credit. Its generated C translation
unit retains the exact pinned helper bodies with only type, constant, division
and ABI-observation support around them. It is evidence code; no C component is
added to the target implementation.

## Negative times and publication

| Nanoseconds | Seconds | Microseconds |
| ---: | ---: | ---: |
| -9223372036854775808 | -9223372037 | 145224 |
| -1 | -1 | 999999 |
| 0 | 0 | 0 |
| 9223372036854775807 | 9223372036 | 854775 |

The output always uses the earlier whole second and a nonnegative fractional
microsecond count. The HIA implementation has four functions, 22 blocks and
98 instructions, including fixed 63-step and 30-step division helpers. Every
length other than 16 returns EINVAL before conversion or memory access and
preserves the complete output. Success writes exactly sixteen bytes.

## Original failure and loader repair

The first build compiled and admitted the HIA object but was refused by the
ordinary loader checker before a subject call. GNU ld produced a valid GNU
lookup table with two buckets and one export. The old checker incorrectly
required the bucket count not to exceed the export count.

The repair accepts empty buckets while retaining the exact section-length
equation and complete regenerated bloom, bucket and chain bytes. The length
check still bounds table allocation before it occurs; all symbol, segment,
dynamic-tag and executable-text checks remain in place. The final native build
was repeated with the repaired checker. The first failed report and original
streams are preserved and receive no successful-build credit.

`single-export-library.so` is a byte-identical copy of the final admitted
17,656-byte library, retained only as a normal, non-executing loader-regression
fixture. Its SHA-256 is
`29ac031dc500ff0a4180fcfb3021825d8cb55153e5b77b85ccad34b0933a3cb1`.
The HIA object SHA-256 is
`6143b6820dd2b53fa81329768b72ba32d9738ad27d82a57f941cc214ba6c7ef0`.

## Complete evidence

`raw-evidence.tar.xz` contains 262 regular files and 8,607,739 uncompressed bytes.
Every member was read back against the original bytes and mode. Its 457,280
compressed bytes have SHA-256
`6a91f15aff3f34edeb56c4692ae1d51b7d1d739cb1f32a913ceab59555bfc7f8`.

The four top-level directories retain:

- `timeval-source-r1`: frozen component inputs, author/model/source logs,
  complete interpreted observations and a verified inner archive containing
  all fifteen original mutant sources.
- `timeval-native-r1`: the compiled pinned-Linux reference, all 1,799 reference
  observations, the original failed HIA build and loader-control logs.
- `timeval-native-r2`: the successful 80-input native build, complete native
  observations, exact compiler/admission/link/stack records, saved replay and
  original command streams/exit codes.
- `timeval-parent-controls-r1`: the 17 observer, 25 replay and 13 final loader
  control results and command records.

The qualified compiler files remain in the existing
[`../linux-time64-native-20261223/raw-evidence.tar.xz`](../linux-time64-native-20261223/raw-evidence.tar.xz)
capsule. Shared-disk exhaustion interrupted summary writing and one attempted
checker edit; the original checker was restored before the one-line repair,
and complete source identities and final checks were reverified. No unrelated
files were removed. Original successful observations and failure receipts are
retained in the archive.

Use `TIME64_NATIVE_COMPONENT=timeval` with the shared native Make targets.
`test-linux-time64-timeval-source` runs the author, model, compiled Linux helper
and actual HIA source checks. The existing time64 workflow now has values,
arithmetic and timeval components; both affected workflows include the new
normal-library fixture in their trigger inputs.

This supplied-value conversion does not read clock hardware or implement
gettimeofday, usercopy, timekeeping, compat32 layouts or default-runtime routing.
Guard bytes do not establish the absence of out-of-bounds reads. Guest
executions are zero and full Linux acceptance remains **HOLD**.
