# Bounded Linux kstrtoull in the shared ordinary test runner

This is an unexecuted shared-source candidate based on commit
75c17b44fb77f648aaac4f55b44b4f057a26857b. It registers kstrtoull as component
23 alongside the existing 22 ordinary components. It does not change the
kernel, default runtime, privileged paths, guest behavior or acceptance flags.

## Existing evidence and the new boundary

The original source14 passed under job 1a2a55690c9-d253-16bff; its complete
report is 05545dc21857b6fbf3eafa10daf75827bad74a32. The independent adapter16
passed under job 1a2a5ba0ac5-d253-17417; its complete report is
7997cabd625c0ab14747b0305c7d97487e01b819. Neither suite is executed by the
new shared integration controls.

The separate ordinary native cohort is recorded by packet
68130a7ab8d488d68944a9c87eb9d5fe67e56138. It bound 103 source files, 52
Python AST modules and nine qualified tool files. The original build used
one closed object, one export, no imports or relocations and the unchanged
ordinary gate. Its 13,117-byte text was bound to the loaded library, with
23,680 required stack bytes against the existing fixed 65,536-byte limit.
The original host made 50,808 calls: 6,351 cases at offsets zero through
seven. It compared 9,592,784 complete input/output root and guard bytes.
Saved readback checked those 50,808 original returns with zero new machine
execution. Small exact original reports are retained as data fixtures.
They are historical evidence, not execution credit for the new shared
runner source.

The original saved MCP start response was lost before persistence. Its
original runtime request and all 13 durable files remain recorded. The full
host JSONL and auxiliary archive are still pending; no missing bytes are
reconstructed here. The new source candidate does not change those limits.

## Interface and inherited semantics

The one public export is native_linux_kstrtoull_v1 with parameter codes
[6, 1, 7]: a captured read-only byte view, a raw unsigned64 radix carrier,
and a separately owned mutable output byte view. These are five flattened
words. Result code 1 carries raw unsigned64 status; effects are 14 and
contract 1. The metadata remains 352 bytes. Success writes the complete
eight-byte little-endian unsigned value; every refusal preserves the
entire output and input roots.

The exact published cases and oracle are reused. The adapter retains all
captured bytes, including bytes following the first NUL, and all high bits
of the radix carrier. Only the HIA leaf applies low32 radix normalization.
The supported normalized bases are zero through 16. This includes the
pinned implementation's base-one zero strings; bases above 16 are rejected
by this bounded contract. Captures have lengths one through 4096 and must
contain a NUL. One leading plus and one trailing LF are allowed as defined
by the original Linux implementation. Overflow precedes trailing syntax
failure. No signed parser or broader undefined-base behavior is added.

## Shared changes

Four native insertions add the registry entry, the two explicit adapter
routes, its 20 author-data pins and its eight-offset policy. All 36 other
native functions and GuardedRoot are preserved as complete source bodies.
The static admission helper remains
8ee2dcae191015a71a8301a4559e853da09a16a6. The existing component mappings,
case routes and offset policies are checked entry by entry.

The source launcher adds 28 fixed functional inputs, 27 of which are new
paths in its pin table. The shared compiler lock already exists there.
The original test script initializes author, reference, cases, text VM,
SOURCE and PROGRAM only inside main. A component-specific initializer
reproduces that initialization without calling main or author --write.
It distinguishes runpy's copied result dictionary from the defining
function globals, checks the five source-module identities against the
frozen stage, and parses the actual HIA text before loading the same 14
original test methods. The four imported project modules and the original
test namespace have separate, explicit provenance.

The collector retains all five original observation lists and the exact
VM COUNTERS. It neither resets counters nor forces calls to equal returns.
The prior source14 counters had a difference of two; future launcher
results must record their own actual values. The new launcher path has not
run and does not inherit the old source14 result.

The Make fragment adds test-linux-time64-kstrtoull-source using the
existing recorded-command macro. The workflow adds the ordinary component
and nine relevant path patterns to each event. All old push and pull-request
patterns remain in their original order, including their existing
differences. No workflow is dispatched by preparation.

## Controls and physical scope

The 214 accepted parent controls are retained as 210 unchanged method
bodies and four explicit complete-parent restorations. The restored
methods preserve all prior assertions against the hash-bound shared22
text. They do not globally replace the current registry. Eighteen new
checks directly inspect the actual shared23 source, including its complete
old 22 entries, five-word ABI, separate input/output observations,
full-width radix and status, literal witnesses, strict data pins,
source initialization, exact staged inputs and event-specific CI changes.

The intended shared suite has 232 methods. Its bounded physical input set
is the union of the original 344 control paths, 36 unsigned functional
source/data paths, seven complete parent/qualification fixtures and this
guide. The shared compiler lock overlaps those source groups, yielding
387 distinct paths. The final candidate manifest fixes every byte, SHA256,
Git blob and file mode. This is a declared source-control inventory, not
a claimed native runtime closure or an actual execution read set.

The new synthetic matrix will record 50,808 observations and 9,592,784
complete root/guard bytes if the controls pass. These are model-derived
records only. Original source14 and adapter16 are not imported or rerun by
the shared controls. Their source files are inspected as data. A future
bounded launcher run, full shared source controls and any future ordinary
native qualification require their own original requests, complete
streams, authoritative exits and before/after identities.

## Reversibility

The candidate retains exact complete shared22 control and launcher fixtures.
The four core files and the control changes have explicit ordered
substitutions and complete forward/reverse file identities. Four historical
test method changes are separately reversible. Current-file identity maps
are updated to the new files without weakening identity, ABI, stack,
linker, read-only input or output-preservation assertions.

All work recorded by this candidate is Git creation and pure in-memory
source inspection. It has started no host process, compiler, decoder,
gate, library load, native call, VM suite, guest or workflow.
