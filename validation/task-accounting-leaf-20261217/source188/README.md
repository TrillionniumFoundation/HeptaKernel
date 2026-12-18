# Ordinary task accounting event reduction: source qualification

The three new HIA exports initialize one ordinary owned record, apply exactly the
next externally supplied event, and snapshot the stored values into the existing
current40 and sample96 formats. Configuration and TID/TGID incarnation tags are
full-width fields. Initialization requires all 160 state bytes to be zero.
An accepted event advances its sequence exactly once without wrap; ADD_AND_SEAL
closes the stream permanently. SEALED is an event-stream state, not kernel exit.

Nine counters use complete-u64 modulo sums; RSS retains the unsigned maximum.
Per-task I/O bytes accumulate before the existing resource normalizer shifts
that task's total by nine. Different tasks must be normalized before their block
counts are merged. Snapshots preserve full nanoseconds and leave state unchanged.
The supplied 64/136/160/40/96-byte buffers are live, fully allocated, stable and
exclusively owned where mutable. Normal refusals preserve every mutable byte.
Bytewise stores do not provide concurrent atomic publication or fault rollback.

The five new source files contain HIA, ABI, deterministic author, independent
integer oracle and documentation. The original source check actually completed
with exit 0: eight functions, complete type/CFG and field-expression bindings,
658 data cases including 24 independent whole-history folds, five existing
numeric-oracle interface checks, and five structural source controls. The
complete author regeneration matched. Independent root review read the full
HIA/author/oracle/ABI/document and verified exact inputs/evidence with zero model
reruns. These source counts are not native calls.

The archive preserves the complete frozen source188 directory, old ABI metadata
draft, original source-check outputs and explicit tool-return transcription,
complete independent review, selected original Linux/task/value reference files,
and fixed-commit GitHub response texts plus exact referenced blob bytes.
Every regular member was read back byte-for-byte and mode-for-mode. Existing
filesystem originals were compared again after archiving. No old report is
rebased or rewritten. The source check's execution tool combined stdout/stderr;
the transcript does not claim separate stderr capture or recreate absent streams.

Compiler acceptance, original machine code, ABI/stack and ordinary native host
evidence remain separate qualifications. Actual scheduler/clock/MM/I/O event
acquisition, task/group authority, dead-thread and waited-child transfers,
previous CPU-adjustment ownership, real syscall integration and full Linux
acceptance remain open. This release changes no existing production path.
