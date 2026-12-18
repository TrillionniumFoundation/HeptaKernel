# Accounting leaf: reusable build and ordinary host qualification

These tools exercise the supplied-record reducer described by the
[accounting leaf contract](native-task-accounting-leaf.md). They do not acquire
scheduler, device, MM or context-switch events. Task/group tags are supplied
record fields, not kernel identity or permission authority. Group aggregation,
child/reap transfer, actual resource syscalls, usercopy and fault behavior remain
outside this component.

The five frozen accounting188 sources are unchanged. Their original ABI
qualification metadata is not rewritten after a later run. The completed
local191 build and local194 ordinary host/saved campaign are provenance for this
tool transfer. They do not qualify a newly built report from these new sources.

## Explicit stages

Use the independent tools/task_accounting_leaf.mk fragment from the repository
root. It does not change or require an include in the root Makefile. Every target
has an independent recipe and no prerequisite that runs a hidden earlier stage.

| Target | Operation |
|---|---|
| check-task-accounting-leaf-source | Author representation check of the complete frozen HIA text |
| prepare-task-accounting-leaf | Source closure, fresh ASTs and pure-data inventory; no compiler/native report |
| build-task-accounting-leaf-native | Explicit qualified compilers, identical object pair, admission/link, complete ABI/text and stack checks |
| verify-task-accounting-leaf-native | Re-read the original native report and artifacts; no new compilation or subject entry |
| test-task-accounting-leaf | Ordinary owned-buffer campaign from an explicit compiled report |
| verify-task-accounting-leaf-saved | Recompute saved observations without loading or calling the subject |

The five qualification stages after the optional author check are prepare,
build, native-report verification, host, and saved. No workflow or scheduled
task is installed by these files.

For example, with Python 3.12 and assertions enabled:

    make -f tools/task_accounting_leaf.mk prepare-task-accounting-leaf \
      TASK_ACCOUNTING_LEAF_PREPARED_OUTPUT="build/accounting prepared"

    make -f tools/task_accounting_leaf.mk build-task-accounting-leaf-native \
      TASK_ACCOUNTING_LEAF_CORE_COMPILER="build/core-compiler/native-compiler" \
      TASK_ACCOUNTING_LEAF_DISJOINT_COMPILER_DIR="build/link-disjoint-compiler" \
      TASK_ACCOUNTING_LEAF_NATIVE_OUTPUT="build/accounting native"

    make -f tools/task_accounting_leaf.mk verify-task-accounting-leaf-native \
      TASK_ACCOUNTING_LEAF_NATIVE_REPORT="build/accounting native/report.json"

    make -f tools/task_accounting_leaf.mk test-task-accounting-leaf \
      TASK_ACCOUNTING_LEAF_NATIVE_REPORT="build/accounting native/report.json" \
      TASK_ACCOUNTING_LEAF_HOST_OUTPUT="build/accounting host"

    make -f tools/task_accounting_leaf.mk verify-task-accounting-leaf-saved \
      TASK_ACCOUNTING_LEAF_HOST_REPORT="build/accounting host/report.json"

Equivalent Python invocations use -I -S -B. Prepare takes --prepare-only --output
NEW. Build takes --core-compiler CORE --disjoint-compiler-dir DIR --output NEW.
Native verification takes only --verify-only NATIVE_REPORT. Host takes
--native-report NATIVE_REPORT --output NEW. Saved takes only --verify-only
HOST_REPORT and locates the original native report through that recorded host
report. Output directories must be absent; failed/interrupted originals are not
resumed or overwritten.

The host Make target defaults to a planned 600-second GNU timeout with TERM and
a 30-second KILL grace. This is a guardrail, not a native budget measurement for
the new tool. Retain the actual command, stdout, stderr and exit/signal records.
The fragment supplies no cgroup cap or process-group terminal proof. External
bounded controllers may provide those receipts; timeout or missing output cannot
be converted into PASS.

## Portable source and native-report binding

Locations derive from the repository containing each script. Compiler paths,
native reports, host reports and new output directories are explicit inputs.
No session workspace, fixed compiler installation, original191/194 output path
or external frozen-file location is embedded.

Reports still preserve absolute paths to the actual files used. Reverification
requires those paths and bytes; portability permits a fresh checkout/build,
not editing or rebasing an old report.

The builder discovers its full component closure from current imports, existing
compiler/prelink inputs and the stack checker. It includes this builder, host,
Make fragment, host document, the fixed HIA/ABI/author/oracle and author helper.
A previously observed source count is never substituted for the actual set.

The local191/194 validation root also contained an available 221-file snapshot.
The reusable tools check the complete freshly discovered component dependency
closure, including all current/saved bytes and host, builder and oracle ASTs.
They make no claim that unused files or a complete repository checkout were
enumerated. The full component closure is rediscovered for each entry; current
and saved byte validation outcomes are not cached.

Before project imports in host/saved mode, every reported current and native-saved
source is checked, including all three critical modules. After import the closure
is rediscovered and compared again. Prepare needs no compiler or native report.
The host saves its exact runtime binding in tool/host-freeze.json inside its
output: script/AST, Python executable, source files, native report, library,
complete text, decoder executable and eight original compiler-related files.
Phase checks reread the Python/compiler/library/report bindings. Each entry
performs fresh full source/saved checks and whole loaded-text checks on both sides.

The ctypes standard-library bootstrap, including PyDLL(None), precedes the
audit hook. The hook precedes every repository import. During unbound bootstrap
and prepare it permits no process or library load. Host permits one exact subject
library; saved permits no library load. The only process accepted in host/saved
is the pinned read-only objdump invocation on the complete bound text. This is
an application validation guard, not a claim that Python or its standard library
runs no native code.

## Graph and ordinary allocation contract

A fresh build must demonstrate one object, three ordinary export ABI records,
three exports, zero external relocations and 992 metadata bytes. The HIA text is
compiled twice under an empty PATH, with complete equal objects and empty stderr.
The unchanged prelink24 gate admits the same sealed object used for linking.
Admission tooling is distinct from accounting subject entries.

The verifier preserves the original report and binds all source copies, object
bytes, metadata, three export offsets, gate artifacts, linked library and tool
identities. Stack analysis covers all three exported call graphs under the
unchanged policy: 3 * (export stack + 8) + 4096 <= 65536. It does not infer full
syscall stack safety or arithmetic-exception freedom.

| Export suffix | Complete roots | SysV argument words |
|---|---|---:|
| init | config64 read, state160 mutable |4|
| apply | event136 read, state160 mutable |4|
| snapshot | state160 read, current40 mutable, sample96 mutable |6|

All roots are separate, fully allocated ordinary buffers with 64 allocated guard
bytes on each side. Their complete allocation spans must be disjoint. Every
owner remains live to final readback. Only explicit config/event inputs may be
refreshed after a call returns; this inventory refreshes event inputs only.
State and snapshot output roots are never reset. Snapshot preserves its state
input; every normal nonzero return preserves all participating roots.

All negative cases change numeric fields within exactly sized allocations.
There are no invalid/null/protected pointers, alias controls, permission probes,
out-of-allocation lengths, fault injection or usercopy experiments.

## Campaign and original observations

The unchanged194 campaign source plans 116 entries: 30 init, 53 apply and
33 snapshot. The frozen independent188 bytes oracle predicts 35 successes and
81 normal numeric refusals: 58 INVALID, 12 STALE, 10 CLOSED and 1 EXHAUSTED.
Its 172 roots have 55 repeated state uses, 18 repeated snapshot-output uses and
22 event refreshes. These remain model counts until a new run records actuals.

The cases cover from-zero initialization, same-state progression, replay and
sequence skips, full-u64 identities/headers, sequence exhaustion, LIVE-to-SEALED,
sealed refusals, nine counter wraps, unsigned RSS maximum, both CPU modes,
disabled I/O, invalid canonical state, and refusal/recovery with persistent
outputs. Supplied boundary states are labelled and not claimed as prior native
outputs. The output-reuse case across three distinct state roots is explicitly
distinguished from same-state progression.

I/O bytes accumulate per task before downstream division by 512. One leaf's two
256-byte events and two separate 256-byte leaves remain distinct observations.
The integer >>9 comparison does not call a rusage formatter. No CPU-adjustment
provider is called either.

The four fact phases are ATTEMPT before FFI entry, RETURN after actual return,
RAW after the complete raw record is flushed/fsynced, and VERIFIED after all
value/source/text checks. RETURN/RAW/VERIFIED advance in-memory facts before
journal I/O. Missing/unreadable counters remain UNKNOWN; malformed retained
counters are INVALID. No missing counter is replaced with zero.

Every raw observation includes its exact export address, complete read and
mutable buffers, guards, pre-refresh bytes, full-u64 return and source/text
identity. Global per-root replay checks continuity across changing operation
argument sets. All inactive roots remain live and all final envelopes are read.

Saved replay requires a successful original host report, complete immutable
artifacts, full counter equality, the four-phase journal and raw-line hashes,
fresh deterministic oracle results, all buffer bytes and allocation metadata,
global continuity, and unchanged native and host reports. It never dereferences
recorded pointers, loads the subject or calls an export.

Source-only preparation, synthetic replay, Make dry runs and older191/194
results remain separate from a fresh new build/host/saved qualification.
Full Linux acceptance remains HOLD.
