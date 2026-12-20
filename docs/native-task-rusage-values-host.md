# Ordinary-buffer resource value core: build and observation entry

This entry qualifies only the numeric value transformations in
[the resource-value contract](native-task-rusage-values.md). The caller supplies
all accounting values. No task, scheduler, mm, I/O-accounting producer, PID,
child-reaping transaction, user-memory copyout, or syscall route is acquired or
implemented here. A successful future host campaign will establish behavior of
these three ordinary-buffer functions on its saved inputs, with the exact
compiler and byte artifacts described below. It will not establish that
getrusage or wait4 is implemented.

The five resource-core source files from source145 remain byte-identical.
Their original ABI qualification fields continue to describe that original
source-only submission. Build and host evidence belongs in separate new reports;
the original ABI report must never be rewritten to claim a later execution.

## Independent commands

Use Python 3.12 with assertions enabled. The six Make targets have no dependency
edges: invoking one does not silently run another. The only Makefile addition
required is:

    include tools/task_rusage_values.mk

| Target | Actual operation |
|---|---|
| check-task-rusage-values-source | Re-render the author text and compare the entire frozen HIA source |
| prepare-task-rusage-values | Pure Python campaign, source closure, full input snapshots, and two fresh critical ASTs |
| build-task-rusage-values-native | Explicit native compiler pair, one-object admission/link, complete text/metadata and stack checks |
| verify-task-rusage-values-native | Recheck the original compiled report and all files; read-only objdump decoding, no HIA entry call |
| test-task-rusage-values | Explicit ordinary-buffer native campaign under an external timeout |
| verify-task-rusage-values-saved | Re-read complete original observations and journals, recompute pure expectations, no library load or HIA call |

For example, supply the existing original compiler directory rather than
bootstrapping a replacement:

    make prepare-task-rusage-values \
      TASK_RUSAGE_VALUES_PREPARED_OUTPUT="build/resource prepared"

    make build-task-rusage-values-native \
      TASK_RUSAGE_VALUES_CORE_COMPILER="build/core-compiler/native-compiler" \
      TASK_RUSAGE_VALUES_DISJOINT_COMPILER_DIR="build/link-disjoint-compiler" \
      TASK_RUSAGE_VALUES_NATIVE_OUTPUT="build/resource native"

    make verify-task-rusage-values-native \
      TASK_RUSAGE_VALUES_NATIVE_REPORT="build/resource native/report.json"

    make test-task-rusage-values \
      TASK_RUSAGE_VALUES_NATIVE_REPORT="build/resource native/report.json" \
      TASK_RUSAGE_VALUES_HOST_OUTPUT="build/resource host"

    make verify-task-rusage-values-saved \
      TASK_RUSAGE_VALUES_HOST_REPORT="build/resource host/report.json"

Output directories must be new. A failed or interrupted output directory is
preserved and is not a place to resume or overwrite a campaign. Keep the launch
command, stdout, stderr, and exit or signal record alongside these directories.
The host target uses GNU timeout with TERM and a 30-second KILL grace. Its
3600-second default is a planned bound, not a measured qualification or a promise
that the campaign fits. It can be selected explicitly with
TASK_RUSAGE_VALUES_HOST_SECONDS. A timeout must retain the partial artifacts and
cannot produce a saved-PASS result.

There is no workflow, dispatch, bootstrap, router integration, or default-target
activation in this entry.

## Exact functions and physical buffers

| Operation | Export | Ordered root sizes | SysV register words |
|---|---|---|---:|
| normalize | native_task_rusage_normalize_sample | read96, write88 | 4 |
| merge | native_task_rusage_merge | read88, read88, write88 | 6 |
| snapshot | native_task_rusage_snapshot | read88, write144 | 4 |

Every root is an ordinary live ctypes allocation. Each logical region has exactly
its declared complete size and has 64 allocated canary bytes on each side.
All allocations are retained together through final readback and their full
physical intervals are checked for overlap. Mutable outputs are distinct from
every input. No readonly input aliases another root in this campaign either.
The host makes no protected mapping, inaccessible page, invalid pointer,
out-of-allocation view, or cross-address-space access.

Invalid versions, page-shift values, and I/O configuration flags are ordinary
numeric contents of complete allocated records. These exercise value refusal:
the return is the full u64 encoding of -22 and the complete output is unchanged.
The host does not exercise malformed root lengths, pointers, or fault behavior.

The campaign includes full-u64 values, individual modular-sum wraps, signed
nanosecond boundaries including INT64_MIN, independent user/system time,
disabled I/O accounting, per-contributor bytes-to-512-block rounding, unsigned
peak selection before KiB wrapping, explicit output offsets and seven zero
slots, differing page units, and deterministic random values. Five chained
histories consume actual prior outputs and reuse the same retained roots.
Each has two normalizations, one merge, one snapshot, a repeated normalization,
and a repeated merge/snapshot pair.

Counts are derived from campaign() and saved in campaign.json. Source closure
counts come from the fresh filesystem and full imported source graph. Neither
a source-fixture file count nor a partial checkout count is a qualification
constant.

## Compilation and admission binding

The build uses the unchanged locked Core compiler for the original prelink tool
and the unchanged disjoint qualification procedure for the resource object.
It validates the original compiler report and all original compiler inputs,
without modifying that report or its absolute paths. It calls only the generic
compile_twice and admit_and_link facilities; the VFS/default/router build entry
is not called.

The subject HIA source is compiled twice under an empty PATH. Both successful
stdout object files must be identical, both stderr files empty, and the source
copy must equal the original source byte-for-byte. The completed subject counts
are one source pair and two completed compiler outputs. They are not totals of
all compiler attempts: interrupted/failed pairs can leave original attempt
files, and the prelink tool compiler receipt is recorded separately.

The actual object must be ELF64 little-endian x86-64 ET_REL. Its public symbol
set is exactly the three exports above. All external relocation sections are
empty. The actual ABI inspector must yield three disjoint records, contract 1,
read/write/trap effects, u64 results, and 4/6/4 register words. The .hia.abi
section must have a 32-byte HIALVW01 header and three 320-byte records, for
992 bytes, with 8-byte alignment.

One sealed object is admitted by the original prelink24 gate. The actual gate
result must say one object, three records, and zero external relocations, with
a 256-byte output, order [0], zero padding, and all memfd seals. Link and ABI
inspection consume the same sealed bytes. The generic loader binds the
six-word merge signature but receives no observation vectors, so admission
does not make a resource-core entry call.

The complete object text must occur unchanged in the linked image at one common
base for all three exports. Complete metadata is equal; symbols, shared-file
hash, absence of dynamic relocations, and all build artifacts are bound.
The report and every nested object, admission, and library path are bound to
the actual output directory. Read-only report verification checks the original
report bytes before and after verification.

The stack analysis covers all three export call graphs using the original
policy, 3x capacity plus 4096 bytes, and the unchanged 65536-byte standalone
limit. The caller's return slot is included. Only the locked backend's exact
64-bit div rcx bytes (48 f7 f1) and not rax bytes (48 f7 d0) are newly admitted
as instructions that do not change the stack. Other operands, encodings, modes,
memory forms, and existing refusals stay rejected. Division sites are explicitly
recorded as possible arithmetic exception sites. This change is a stack-effect
model, not proof of divide-exception freedom or of a full syscall stack.

## Observation originals and interruption

Before and after every subject entry, the host discovers the full source set,
reads every current source and every saved copy in full, compares the bytes,
and freshly parses both the host and builder ASTs. No file-set or source
validation result is cached. All loaded .text bytes and the shared library's
file identity are checked before and after each call.

The append-only journal has four records per completed call:

1. ATTEMPT, persisted before the FFI call.
2. RETURN, persisted after it returns.
3. RAW, after the full return and every touched root's before/after envelope
   are durably appended to observations.jsonl.
4. VERIFIED, after comparison with the immutable source145 Python oracle,
   complete readonly-input/output/canary checks, source reread and loaded-text
   reread.

Each journal append is flushed and fsynced before counters.json is atomically
replaced. The counters are the last persisted prefix, not a claim that no
later in-memory event happened. An interruption between journal append and
counter replacement can leave a longer journal prefix. Missing counters mean
UNKNOWN; they do not mean zero calls. A failure preserves that distinction,
the current phase, per-operation counts, complete raw observations, and error.

A successful run requires equal attempt, return, raw and verified counts, exact
per-operation totals, two entry source checks per call, the full four-stage
journal, and complete final envelopes for all roots. The independent final
report is written only after the full saved-data audit and final source,
library, native-build and retained-root readbacks. Counters can therefore lead
the final report during interruption; a PASS counter alone is not host
qualification.

verify_saved reads a PASS report with unchanged original bytes, checks the
original native report and its exact saved copy, checks every artifact and
current/saved source, reconstructs the deterministic campaign, and validates
every raw observation, root allocation, expected transition, raw-line hash,
journal phase and counter snapshot. It neither loads the shared object nor
calls an HIA function. A plain data fixture of this validator is source-only
evidence and cannot be used as an actual native observation trace.

## Remaining qualification

This candidate includes source and pure-data/static validation. Compilation,
native admission, actual stack measurements, the ordinary host campaign,
saved replay, and a measured execution budget remain separate gates until
their real original outputs are available. Real Linux accounting providers,
selection, coherent sampling, event identity, child reaping, syscall routing
and user memory remain outside this numeric core, even after those gates pass.

