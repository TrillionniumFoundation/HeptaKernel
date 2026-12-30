# Original-C native qualification of the preserved Linux LCM HIA module

This additive v2 campaign qualifies the existing four scalar LCM exports against
separately compiled, pinned Linux C. It keeps the 12,355-byte
`src/linux_lcm_v1.hepta` unchanged, together with the old author, oracle, complete
labeled corpus, mutation data and text model. The original HIA SHA-256 is
`46b1e6791a81e85a30b2735881e161ee9f37ff04c036c20a81b011949c940995`.

The new author and ABI are `tools/author_linux_lcm_v2.py` and
`compatibility/native-linux-lcm-v2-abi.json`. The native driver is
`tests/test_linux_lcm_v2_native.py`. Its source closure binds every direct and
transitive local input, the original public ABI and native gate, stack policy,
qualified transport and replay audit, C reference helper and source lock, this
document, and the dedicated workflow. Root Make, README and unrelated component
files are outside that closure.

This document defines the campaign and its gates. An actual terminal build,
native and replay report is required before counting any planned invocation as
executed. It does not itself assert that a run has passed. The component remains
an explicit opt-in: default runtime adoption is false and full Linux acceptance
is `HOLD`.

## Four HIA exports and the actual C comparison

Every HIA entry has two complete unsigned 64-bit scalar arguments, an unsigned
64-bit result, effects `8`, and public parameter kinds `[1,1]`. There are two
physical words, within the unchanged original compiler's six-word public limit.
The entire module contains four public functions and three private providers:
two selected-width GCD helpers and the complete 64-bit divider.

| HIA export | Selected numerical input width | Original-C export | Actual C arguments and result | Correct-result comparison |
| --- | --- | --- | --- | --- |
| `native_linux_lcm32_v1` | 32 bits | `oracle_lcm32` | `unsigned long, unsigned long -> unsigned long` on LP64 | Full HIA value equals low 32 bits of the separately retained C value |
| `native_linux_lcm64_v1` | 64 bits | `oracle_lcm64` | Same LP64 ABI | Full HIA value equals full C value |
| `native_linux_lcm_not_zero32_v1` | 32 bits | `oracle_lcm_not_zero32` | Same LP64 ABI | Full HIA value equals low 32 bits of the separately retained C value |
| `native_linux_lcm_not_zero64_v1` | 64 bits | `oracle_lcm_not_zero64` | Same LP64 ABI | Full HIA value equals full C value |

For numeric32 calls, only the C caller's two numerical arguments are selected
with low-32 normalization. They are still passed through two real
`ctypes.c_ulong` arguments; the return type remains `ctypes.c_ulong`. The C
wrapper performs no narrowing. For numeric64 calls, both complete argument
words are used. HIA always receives the two original raw words.

The full C result is recorded in the observation and in its FFI return event.
The verifier checks it against the independently computed full LP64 result
before comparing its defined projection with HIA. The HIA observation is never
masked. A wrong HIA result that merely shares low 32 bits with the expected
result must therefore fail verification.

This distinction is exercised by 5,554 rows in the original corpus whose full C
result differs from the correct HIA numeric32 result. Those rows are counted
per export and again from actual saved observations. The corpus binding also
records each comparison mask and explicitly states that complete C results are
preserved. It would be incorrect to assert full HIA/C equality for every row.

The driver requires a little-endian Linux x86-64 LP64 process, checks the actual
pointer, `size_t`, `unsigned long`, `int` and HIA word sizes, and validates each
configured FFI function's argument and return types immediately before calling
it. Every observed argument and result must be a Python `int` within its full
unsigned carrier range; booleans, negative values and over-wide integers are
rejected. Numeric32 qualification is a numerical projection of an LP64 run; it
is not an executed ILP32 C ABI.

## Pinned original C and configuration

`tests/linux_lcm_v2_reference.py` builds and verifies the original-C fixture.
`compatibility/native-linux-lcm-v2-linux-source-lock.json` binds 20 complete
original files and four unchanged selected regions totaling 848 bytes: the
original `swap` macro, the selected `gcd` fallback, `lcm`, and `lcm_not_zero`.
The Linux input is pinned at commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`; the retained LCM source is
`tests/linux_reference/lcm_locked/lib/math/lcm.c`. Exact source provenance,
offsets, compilation configuration and dependencies are recorded by the lock
and reference report.

The selected configuration is LP64 with `CONFIG_CPU_NO_EFFICIENT_FFS=1`.
Original arithmetic and zero-result fallback behavior are retained. The
efficient-FFS branch, dynamic static-key selection and ILP32 ABI are outside this
executed profile. The frozen helper binds the exact C bridge and its compiler
type assertions; the lock binds the selected original source regions and their
complete containing files.

Each final native campaign builds a fresh pair of reference libraries. The
helper records the controlled build environment, tool identities, original
source and wrapper snapshots, commands and actual dependencies. Both C
compilations must produce identical files with exactly the four declared
exports, no undefined symbols and no `DT_NEEDED` dependencies. Readback of a
completed reference report is file/ELF-only. Separately retained preliminary
reference evidence does not substitute for this final pair.

## Complete original corpus and actual incorrect subjects

The existing 29,760 labels, ordering and duplicate stimuli are preserved. The
ordinary counts are 7,216 for each numeric32 export and 7,664 for each
numeric64 export. There are 332 repeated entry/raw-pair rows. Each original
case's two arguments and absence of a memory output are checked against the
new scalar adapter. Complete original and adapted row digests, selected-value
pair digests and repeated-pair counts are retained. This is a broad finite
corpus, not exhaustive enumeration of the physical 64-bit pair domain.

The 42 original returning mutation definitions are preserved as exact pure
mutation data without importing their historical test module. Their scope is
one named function: 24 ordinary LCM changes, 12 `lcm_not_zero` changes, two
private GCD changes and four private divider changes. The driver binds each
complete candidate's byte length and SHA-256, changed function, witness export
and seven-function inventory. The other six function bodies must remain
byte-for-byte identical. A private-provider mutation can affect any export
that calls that provider; no claim is made that the other exports' semantics
remain unchanged.

One additional incorrect module returns `4,294,967,296` for the numeric64
zero/zero witness. It checks that an observed HIA error cannot be truncated to
a 32-bit C-like carrier. All 43 incorrect sources are actually compiled and
loaded separately. Each is called with its distinguishing witness, while the C
side always calls the correct original function with the correct original
arguments and retains the correct full C result.

The resulting complete plan is:

| Item | Required count |
| --- | ---: |
| Complete HIA modules, including the correct source | 44 |
| Original compiler processes, two subject plus one gate per module | 132 |
| Original native gate calls | 44 |
| Export stack proofs, all four exports of every module | 176 |
| Ordinary HIA calls | 29,760 |
| Actual incorrect-subject calls | 43 |
| Total HIA calls and total original-C calls, each | 29,803 |
| Attempt/return events, both sides | 119,212 |
| Sealed HIA library loads and sealed original-C library loads | 44 + 1 |

Per-entry call inventories are derived from the complete catalog and actual
wrong witnesses. Compiler-attempt auditing is separate from completed-module
counting, so a failed process cannot disappear behind a zero or partial
completed-module total. Any failed attempt retains its process evidence and
source snapshot; it must not be reported as a successful original-tool build.

## Build admission, isolated execution and complete observations

Each module uses the unchanged qualified ordinary compiler twice and the
unchanged original prelink gate. The original complete linked-text decoder and
stack policy must admit all four exports; an unused export is not exempted
from the stack proof. The public ABI is checked before compilation. Subject
builds do not call or load the subject library.

One separately launched scalar worker executes the complete ordered plan. The
recorded command includes the exact frozen driver, build report, reference
report and output path. Parent/child PID relationships, process-group cleanup,
exit status, empty error stream and the 900-second timeout are bound into the
campaign. The worker must complete before success is recorded.

Every HIA library and the C library is loaded through the unchanged sealed
loader. Each call observes the entire sealed file and complete loaded text
before and after entry. Their identities and seals must remain identical to
the admitted library binding. All sealed library descriptors stay live until
the worker finishes and are then closed with failure-aware cleanup.

For every call, the saved row contains its exact index, group, source variant,
original label, export and two raw input words. Separate HIA and C observations
contain their actual export, ordered arguments, complete ABI signature, actual
full return value and before/after library bindings. A separate flushed event
journal records an attempt before each actual FFI call and a return after it.
There are no fabricated memory, alias, guard-page or retained mutable-state
claims for this scalar interface.

The reader checks every row and every event against the complete plan, with no
sampling. It recomputes per-export counts, actual result ranges, selected-pair
digests, repeated-label preservation, the four original function identities,
full C results, correct C projections and each full-width wrong HIA result.
All source snapshots, build artifacts, reference artifacts, native output
members and exact campaign-local paths remain bound. A worker cannot be
substituted from another independently valid build or reference campaign.

## Saved-observation corruption controls

The verifier requires 136 distinct changed-observation controls: 81 row
controls and 55 event controls. These mutate copies of observations already
saved by the actual run; they are not extra HIA/C calls or compiled incorrect
subjects. Every mutation must demonstrably change its input and then be
rejected by the same row/event verifier.

The controls cover labels and repeated stimuli; indexes and boolean indexes;
entry and source identities; missing and extra calls/fields; both ordered
arguments, carriers and ABI types; swapped argument order; real unsigned-long
result typing; boolean, negative and over-wide values; complete loaded-text and
file hashes; library substitution; truncated actual wrong HIA values; missing
returns; and altered event sides, entries and signatures.

For each numeric32 family, additional controls truncate a legitimately wide C
return, substitute the unprojected C return for HIA, or add a high 32-bit limb
to HIA while preserving its low bits. Both row and event verifiers must reject
these changes. Separate controls replace each `lcm_not_zero` entry with the
ordinary LCM entry of the same width, even though the physical C signature is
identical, and corrupt that entry's return.

## Audited saved replay

Saved replay performs complete file, artifact, source, ABI, observation and
event verification inside the unchanged replay audit. The audit permits only
the exact original static decoder invocation over the complete immutable text
of a bound library. The scalar campaign requires exactly 88 static decoder
subprocess attempts: two complete build verifications for each of 44 modules.
The audit must finish inactive and completed with zero rejected attempts.

The subject-entry and sealed-load boundaries retain their explicit replay
guards. Saved replay must record zero new HIA calls, zero C calls, zero
compilers, zero library loads and zero guest executions. Static decoding is
not a subject execution. The terminal replay report retains the original
campaign identity, full readback results, complete audit journal and exact
allowed decoder receipts.

## Local invocation and CI

Restore the pinned ordinary tools without rebuilding them:

```sh
/usr/bin/python3 -I -S -B tools/run_ext2_dir_fd_stat_enumeration_v1_ci.py \
  --restore-tools --output /absolute/fresh/lcm-tools
```

Use distinct fresh output directories for the three stages:

```sh
/usr/bin/python3 -I -S -B tests/test_linux_lcm_v2_native.py --build \
  --core-compiler /absolute/fresh/lcm-tools/qualified-tools/core/native-compiler-rebuilt-2 \
  --disjoint-compiler-dir /absolute/fresh/lcm-tools/qualified-tools/disjoint \
  --output /absolute/fresh/lcm-build
/usr/bin/python3 -I -S -B tests/test_linux_lcm_v2_native.py \
  --run /absolute/fresh/lcm-build/report.json \
  --output /absolute/fresh/lcm-native
/usr/bin/python3 -I -S -B tests/test_linux_lcm_v2_native.py \
  --replay /absolute/fresh/lcm-native/report.json \
  --output /absolute/fresh/lcm-replay
```

`.github/workflows/native-linux-lcm-v2.yml` restores the same compiler capsule,
runs the source/model/reference gates, compiles every correct/incorrect module,
executes the complete scalar campaign and performs audited saved replay. Its
push and pull-request path lists are the exact complete `source_paths()`
closure plus the single original compiler-capsule glob. The driver validates
both lists. An unrelated README, ledger or component edit does not trigger
this dedicated campaign. The workflow retains all success or failure outputs
and does not cancel an in-progress qualification when a new push arrives.

## Evidence and limits

A completed delivery must preserve the actual original-tool reports and
process attempts, full native and C observations, events, stack proofs, sealed
library identities, saved replay audit, source snapshots and preliminary
history with their real status. Preliminary model and C fixture checks are
separate from the final native campaign. An external test-runner or reader
failure must remain labeled as such; correcting it must not rewrite the
original failure or imply that target code was rerun.

The evidence capsule is one logical archive. If transport requires ordered
parts, their byte sizes and hashes, full archive identity, deterministic
assembly order and actual restoration readback must be retained. Complete
member bytes and modes are checked against the manifest and live originals.
External compiler/runtime paths remain bound: archive restoration alone is
not a fresh-location qualification or a fully portable execution package.

This result qualifies the four preserved scalar exports for this original C
configuration and finite corpus. It does not integrate a Linux subsystem,
boot a guest, replace the default runtime, execute all kernel configurations,
or close the complete Linux rewrite objective.
