# Bounded native time64 readonly alias qualification

> The execution totals in the historical sections of this document belong to
> commit `025440942a487d5b26d089258e3ec26c49639f5f` and its retained source
> snapshots. The v2 integration described at the end is a separate source
> candidate for the R5 static builder. No original 1,728-call receipt is
> transferred to this changed source cohort.


`tests/linux_time64_native_alias.py` executes the 1,728 published physical-buffer
cases from `linux_time64_readonly_alias_cases.py` against fresh ordinary HIA
builds of the values and arithmetic components. It qualifies four exports:

| Component | Export | Cases |
| --- | --- | ---: |
| values | `native_linux_timespec64_compare_v1` | 432 |
| values | `native_linux_timespec64_add_safe_v1` | 432 |
| arithmetic | `native_linux_timespec64_add_v1` | 432 |
| arithmetic | `native_linux_timespec64_sub_v1` | 432 |

The complete model matrix and its independently pinned integer oracles remain
unchanged. The runner groups the published cases by component, preserving their
order within each component. Cases are neither sampled nor expanded into
additional native repetitions. The parent-owned timeval work is separate.

## Physical allocation and observation contract

Each call owns exactly two simultaneous `ctypes` buffers. The first allocation
contains the model's complete readonly physical root; both input pointers derive
from that allocation. The second allocation contains the independently owned
output root. Complete root spans must be disjoint, bases must be eight-byte
aligned, address arithmetic must fit u64, and every logical view must fit inside
its resident payload. An invalid harness layout is rejected before a subject call.

Input payload base alignments are 0 and 1; output payload base alignments are 3
and 4. The two logical readonly starts coincide or differ by 1, 7, 8, or 15 bytes,
with both orientations of every partial overlap. Individual view addresses,
alignment residues, root indices, payload and allocation offsets, permissions,
and actual shape lengths are retained. Wrong-shape lengths 0, 15, 17, and 32
still refer to valid resident storage. Empty views do not imply null pointers.

Actual complete allocations are sampled before and after every call. The journal
flushes and fsyncs the complete before state and the six actual ABI words before
invoking the function. A separate returned event records the actual u64 status;
the observation file retains the complete after state. Both root samples must
match the independent integer oracle byte for byte. This checks all readonly
input bytes, both prefix/suffix guards, the whole output payload, and output
bytes outside the logical writable view. `EINVAL` and `EOVERFLOW` must preserve
both complete roots. Comparison output data and return status remain separate.

This is an extension for readonly input overlap only. It does not relax the
existing shared harness's requirement for independent mutable allocations.

## Existing native admission and exact sources

The runner calls `linux_time64_native.build` for fresh `values` and `arithmetic`
directories. Each subject is compiled twice with the separately qualified
disjoint compiler and an empty PATH. The existing native ordinary-graph gate,
sealed object inputs, ABI/ELF validation, complete text binding, and saved stack
analysis remain mandatory. `verify_build` runs before exposing functions and
again after the alias calls. `loaded_exports` supplies the sealed, verified
functions and checks complete loaded text before and after the calls.
Both sealed library contexts remain open until all calls complete. This keeps
their `/proc/self/fd/N` load paths distinct while the loader handles are live.

Source snapshots cover both transitive native build input sets, the nine
published alias-model inputs, and the new runner and control tests. The native
documentation is a result description, not a computational input. Frozen input
copies and live originals must have identical bytes and modes. External copies
retain the qualified compiler directory, core compiler, Python executable,
linker, symbol inspector, and decoder with exact identities. These are not a
claim to capture the complete operating-system environment.

Transparent instrumentation delegates to the unchanged subprocess, CDLL, and
native gate implementations. It records attempted, returned, and raised events,
all subprocess stdin/stdout/stderr, and exact executable identities. Gate counts
refer to the actual gate function invocation, not entry into its Python wrapper.
The library census includes CDLL process-symbol handles used by the existing
gate transport. Compiler counts include both subject compilations and the core
compilation of each gate. These counts do not describe all libc/Python internal
operations. No tests mutate executable bytes.

## Saved replay

The separate `verify` command runs inside `linux_time64_native.no_execution()`.
It rechecks the complete artifact inventory, frozen source and tool identities,
both native build reports, saved ELF/ABI/admission/text/stack evidence, loaded
address relations, every model record, every physical observation, every
attempt/return pair, and the complete execution census. It regenerates the
independent integer oracle from the pinned inputs.

Replay parses the saved decoder output; it does not launch a decoder. It does
not compile, link, dlopen, call a subject, or call the native admission gate.
Successful readback reports these new-execution counts as zero and preserves
the original campaign's counts separately. Replay requires the original absolute
evidence paths and matching source/tool identities. Frozen copies are retained
for recovery; a later changed checkout is intentionally refused.

## Commands

Run from the repository with assertions enabled. All evidence directories must
be new, absolute, and outside the checkout. The following variables are examples;
use a fresh private directory and archive it to the assigned durable work path.

```bash
python3 -I -S -B tests/test_linux_time64_native_alias.py

python3 -I -S -B tests/linux_time64_native_alias.py qualify \
  --core-compiler /workspace/scratch/1bc290c9ba72/heptakernel-work/restored-tools/qualified-tools/core/native-compiler-rebuilt-2 \
  --disjoint-compiler-dir /workspace/scratch/1bc290c9ba72/heptakernel-work/restored-tools/qualified-tools/disjoint \
  --output /tmp/PRIVATE_ALIAS_SESSION/campaign

python3 -I -S -B tests/linux_time64_native_alias.py verify \
  --report /tmp/PRIVATE_ALIAS_SESSION/campaign/report.json \
  --output /tmp/PRIVATE_ALIAS_SESSION/saved-replay
```

The pure-data controls use explicitly synthetic addresses. They cover wrong
root/view mappings, pointers, lengths, result words, missing/duplicate/shared
roots, every before/after input/output/guard byte, refusal preservation,
omitted/duplicate/reordered cases and observations, and journal inconsistencies.
They execute under the no-execution barrier with compilation, loading, subject
allocation, and gate APIs additionally blocked. Synthetic fixtures are never
reported as native executions.

## Scope

This finite matrix establishes bounded host functional correctness for the
published resident readonly-alias cases. Byte canaries detect retained writes;
they do not protect against reads or prove the absence of transient accesses.
The input allocation is logically readonly and is not mprotected by this
runner. No fault, guard-page, SMP, syscall, guest, or default-runtime completeness
is claimed. Full Linux acceptance remains `HOLD`.

## Retained execution

The final local campaign passes all **1,728** native calls, followed by a separate
**1,728-call saved readback**. The complete before/after root comparison totals
**898,560 bytes**. The pure-data suite passes **24 tests**. An additional saved
readback with execution APIs mocked to fail records zero API attempts and zero
execution audit events during verification, after interpreter/module setup.

| Export | Calls | Successful status | EINVAL | EOVERFLOW |
| --- | ---: | ---: | ---: | ---: |
| compare | 432 | 106 | 326 | 0 |
| add-safe | 432 | 76 | 356 | 0 |
| add | 432 | 172 | 216 | 44 |
| sub | 432 | 170 | 216 | 46 |
| Total | 1,728 | 524 | 1,114 | 90 |

The full-shape cases comprise 80 exact aliases and 784 partial aliases. There
are 864 wrong-shape cases. All expected error statuses are successful
qualification observations, not harness failures.

| Activity | Final attempted | Final returned | Earlier campaigns returned | All campaigns returned |
| --- | ---: | ---: | ---: | ---: |
| Subject calls | 1,728 | 1,728 | 2,592 | 4,320 |
| Subject compiler invocations | 4 | 4 | 8 | 12 |
| Core gate compiler invocations | 2 | 2 | 4 | 6 |
| Native admission gate calls | 2 | 2 | 4 | 6 |
| CDLL loads/handles | 8 | 8 | 16 | 24 |
| Decoder invocations | 2 | 2 | 4 | 6 |
| Linker invocations | 4 | 4 | 8 | 12 |
| Symbol-inspector invocations | 6 | 6 | 12 | 18 |

All listed attempts returned; there were no raised invocation events. The final
eight CDLL events comprise two admission-gate loads, two process-symbol handles,
two build-time subject loads, and two sealed subject loads for the alias calls.
All saved readbacks add zero compiler, decoder, linker, library, gate, or
subject execution. The final campaign freezes 92 repository inputs and 39
external tool files, with 304 additional artifact identities (including nested
build input copies).

The earlier native attempt is retained as `FAIL`. It completed the 864 values
calls before the sequential loader reused `/proc/self/fd/5` for arithmetic and
returned the earlier library handle. Missing arithmetic export lookup stopped
execution before an arithmetic subject call. Keeping both sealed contexts live
fixed this runner-lifetime issue. Both components were freshly rebuilt for the
successful CLI campaign, and the subject object/library hashes matched the earlier build.
An earlier pure-data control log also retains its corrected expectation error:
unequal seconds compare to -1, rather than returning their arithmetic difference.

The original successful CLI campaign and both of its saved readbacks are retained
unchanged. The parent subsequently requested removal of explanatory inline
comments from the new runner and tests. The final source and test ASTs are
identical to that successful version; the byte identities changed. A final fresh
campaign and both readbacks therefore bind the exact comment-free files. This
rerun was for source-identity finalization, not for the parent's Make wrapper.

The shared harness remains SHA-256
`28068506ee9c9e2f96695850a0d84f76b7e258975c1059db894c9c789c358529`.
The final build uses the parent's frozen ordinary-ELF helper with SHA-256
`af0b46dbc5b99d48ee18d392a653214bbdfee30ebf3fd1ea124c0132d0d4d567`.
No shared source, harness, build rule, CI, or global documentation was edited by
this work, and no commit or push was performed.

Live evidence paths:

- `/tmp/heptakernel-time64-alias-native-r1-_kji1bko/campaign-frozen/report.json`
- `/tmp/heptakernel-time64-alias-native-r1-_kji1bko/frozen-saved-replay/report.json`
- `/tmp/heptakernel-time64-alias-native-r1-_kji1bko/audit-frozen-replay.json`
- `/tmp/heptakernel-time64-alias-native-r1-_kji1bko/frozen-controls.stderr`
- `/tmp/heptakernel-time64-alias-native-r1-_kji1bko/campaign-final/report.json` (original successful CLI)
- `/tmp/heptakernel-time64-alias-native-r1-_kji1bko/campaign/report.json` (failed history)

The durable evidence directory is
`/workspace/scratch/1bc290c9ba72/heptakernel-work/time64-alias-native-r1/`.
Its `evidence.tar.xz` retains the entire private session, all three campaigns, complete
observations, cases and execution journals, all build/command/control/replay
logs, frozen inputs, tool copies, and final deliverable copies. `manifest.json`
records its exact size and SHA-256, member inventory, report identities,
per-attempt and aggregate execution counts, and archive verification result.
`attempt-1-history.tar.xz` is the earlier durable failure checkpoint.
`original-cli-history.tar.xz` preserves the successful CLI before comment cleanup.

The main archive's top-level member is
`heptakernel-time64-alias-native-r1-_kji1bko`. Recovery to `/tmp` recreates the
original absolute evidence paths; do not overwrite an existing session. Restore
only after checking the archive identity and members against the manifest.
Source/tool identity checks remain mandatory after recovery. The archive is a
retained local qualification capsule, not a relocatable runtime deployment.

## R5 static-builder integration candidate

This revision preserves the public `qualify` and `verify` commands, the
`tools/run_linux_time64_alias_models.py` model entry point, the Make targets,
the original 24 controls, case ordering, two physical allocations, three
logical views, complete root comparison, and the lifetime of both sealed
runtime libraries. The aliases still cover only values and arithmetic; the
generic R5 builder retains its separate timeval component.

The complete values ABI must retain 5 exports. The arithmetic ABI must retain
3 exports, including normalize, even though this alias matrix calls only
compare, safe add, add, and subtract. The checks read both actual pinned ABI
files and compare their complete ordered export lists with the independent
models. Neither ABI is reduced to the alias subset.

The v2 execution journal observes the actual original
`hia_link_scalar_support.gate_call` used by the static helper. Each component
build expects 2 subject compiler processes, 1 Core gate compiler, 1 original
gate call, 2 linker processes, 3 symbol inspections, and 1 decoder. Its build
loads are only the gate library and the process symbol handle. Subject
libraries are loaded once per component in the separate runtime phase.
These are admission conditions for a future qualification, not new execution
credits.

Subprocess arguments are passed to the original callable unchanged. Captured
byte streams remain captured byte streams. For the static helper's redirected
streams, the recorder retains the same open stdout/stderr objects and reads
their regular descriptors separately without seeking, flushing, substituting
pipes, or changing the original options. It binds the helper's original
command and stream receipts, absolute tool identities, sealed input descriptors,
and explicit `--hash-style=gnu`. Nonzero returns and
`TimeoutExpired` retain available original stdout/stderr, including partial
redirected output. A failed stream read is recorded as a recording failure,
rather than fabricated output.

Preflight, both builds, native observations, and final readback have separate
phase receipts. Every phase writes allowed/refused audit events and the
attempted/returned/raised counts from the actual journal in a `finally`
block. A caught refusal remains fatal. The `verify` CLI writes its readback
receipt to a fresh, separate directory and retains a failed readback report.
It never changes the original qualification directory. Successful replay
also checks all original phase files and binds their counts to the complete
ordered journal.

The operation-stage phase observer begins after Python module imports.
It does not claim that CPython's earlier ctypes initialization is a subject
load, or claim to count arbitrary C calls from audit hooks. Actual subject
calls are counted by the existing invocation journal. The isolated
source-control driver separately records permitted standard-library ctypes
initialization and the original controls' deliberate empty-argument
`sys.audit` probes.

Eleven added controls supplement the original 24. They use Python callbacks,
synthetic addresses and temporary byte files only: complete 5/3 ABI retention;
the static census; unchanged file-stream forwarding; captured failure and
timeout output; redirected timeout output; the actual gate dependency hook;
phase failure persistence; caught-refusal persistence; fresh saved-readback
failure persistence; original phase-record mutation rejection; and actual public CLI delegation through pure stubs. These
fixtures provide no compiler, decoder, gate-machine-code, library-load,
subject-call, guest, or privileged execution credit.

The preparation-time document in the frozen source archive predates the
completed 35-control cohort recorded below. Native qualification remains
separate and retains its own exact inputs, commands, streams and results.
Use the frozen v1 source snapshots to read the original v1 receipts.

## Completed R4 source-control cohort

The frozen R4 runner `501deb23f195435bca5b8caaff52a0110b185fc7` and controls
`b092feae8a8b91dd25e20f6f8e9d60f5a5500725` subsequently completed all 35 controls
in durable job `1a2a2198956-d253-11998`. The authoritative exit is zero and
both outer and inner streams are complete. The original 24 test methods are
byte-identical; eleven additional controls include actual CLI delegation for
both public subcommands through pure Python stubs.

The source audit retained all 109 input files unchanged, observed 53 project
file reads and 48 imported project modules, and recorded zero forbidden actual
execution events. It separately retained one standard-library ctypes process
handle initialization and nine deliberately synthesized audit probes. No
compiler, decoder, admission-gate machine code, subject-library load or subject
function ran in this control cohort.

Review of the unexecuted R3 candidate found that the local `verify` parser
variable shadowed a newly added function. R4 names the new delegate
`run_saved_verification` and preserves the original argument definitions. The
new direct CLI control covers the corrected call site. The R3 source and
preparation records remain retained without a test or native-success claim.

These standalone control results bind the frozen three-component R5
dependency snapshot. The later R7 combination preserves all six shared
components, including calendar, predicates and jiffies, and passed the same
35 alias controls inside the eight-command, 131-control combined cohort.
The combined tree retained all 139 physical source files and nine
qualified-tool files unchanged; the alias source declaration contains 94
files. Complete command streams and byte/mode readback are retained under
`validation/linux-time64-native-static-admission-20261223/combined-regression-r7/`.
The original standalone evidence remains under
`validation/native-linux-time64-readonly-alias-v1-20261222/public-r5-source-controls-r4/`.

Any later native alias campaign remains a separately recorded result. The
historical v1 native receipts above are not transferred to the changed runner.
