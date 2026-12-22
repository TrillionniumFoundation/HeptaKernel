# Task-pair syscall32 guest evidence — 2026-12-22

The corrected additive guest passed all **32 actual QEMU boots**: 16 PC and
16 Q35. Complete observations account for **240 owner entries**, comprising
32 initialization, 32 actual PIT entries, and 176 syscall entries. The full
runner's saved replay and a separate process's independent saved replay passed.
Both replays added zero guest boots and zero owner entries.

## Execution ledger

| Run | Status | Started guests | Complete verified guests | Verified owner entries | Partial entry count |
| --- | --- | ---: | ---: | ---: | --- |
| r1 | FAIL, retained | 9 | 8 | 60 | Ninth guest unknown |
| r2 | PASS | 32 | 32 | 240 | None |
| All attempts | Separate accounting | 41 | 40 | 300 from complete observations | Overall exact owner-entry total unknown |

The r1 ninth guest timed out before a task PIT entry. Its unobserved partial
owner count is not estimated, erased, or counted as zero. The combined 300 is
the count verified by complete observations; it is not an exact total across
all 41 attempts. The ordinary host 710-call result is a separate qualification
and is not added to this guest ledger.

R2 also verified 112 completed syscall returns, 208 complete trace rows,
5,701,632 trace-capacity bytes, 40,960 final authority bytes, 786,432 parent/child
page bytes, and 128 status-copyout bytes. Sixteen blocked parent continuations
were restored, and 32 bounded children terminated.

## Failure and correction

The additive high-RAX fixtures exposed a full-width comparison in the original
test transport's PIT arming gate. `cmpq $61,112(%r12)` could not recognize
a saved `0x000000010000003d` wait4 number, even though dispatch consumes low32.
The corrected additive source uses the read-only `cmpl $61,112(%r12)` and
preserves all 64 saved RAX bits. The binder checks exact bytes
`41 83 7c 24 70 3d` and the normal timer-arm call in both ELF encodings.
Existing armed-state, parent-action, and successful-result gates remain.

Every image was rebuilt and fully reproved. Across all 16 paired r1/r2 images,
the only changed allocated byte is the compare's REX prefix, `49` to `41`.
No loaded machine code was patched. Timeout, raw-frame capture, instruction
interpreter, native HIA source/objects, and original stack policy were unchanged.
The r1 source tree and failure evidence remain frozen separately from r2.

## Stack and source gates

The 16 images bind 19 complete native objects: three ordinary objects reused
from the verified syscall32 native report, and 16 unchanged Core objects
compiled twice each. R2 binds 233 source files totaling 3,825,803 bytes.
Seven source/preservation regressions, 37 TR parser cases, eight UTF-8 custody
cases, 23 RF frame models, and seven QMP transport cases passed without native
subject or guest execution.

| Stack | Measured peak | Required, 3× peak + 4096 | Reserved |
| --- | ---: | ---: | ---: |
| Boot | 7,536 | 26,704 | 65,536 |
| Fault | 96 | 4,384 | 16,384 |
| Syscall | 18,352 | 59,152 | 262,144 |
| IRQ | 11,328 | 38,080 | 262,144 |

The original analyzer methods and capacity policy remain exact. The new binder
adds the precise low32 timer comparison while preserving all old transport checks.

## Archive contents and replay

`evidence.tar.xz` contains the complete r1 and r2 output trees, the native
producer's build receipts and objects, canonical source snapshots for each
producer, the source delta, QEMU inventory/wrapper, failure diagnosis, independent
execution ledger, and independent replay logs. `archive-manifest.json` inside
the archive binds every payload member by size and SHA256. The external
`archive-receipt.json` binds the compressed archive and records a full streamed
member readback. Compiler and emulator payloads are not recopied; their exact
qualified identities and the original absolute paths remain in the receipts.
The QEMU binary is pinned to
`d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067`,
and all 169 captured runtime files were checked again after the runs.

The successful independent replay command, from the frozen r2 source root, is:

```sh
python3 -I -S -B tests/test_task_pair_syscall32_guest.py \
  --verify-existing /home/agent/heptakernel-95ba-task-pair-guest-r2/guests
```

Saved verification retains the original canonical producer paths and qualified
tools. This archive is not a path-rewritten replacement receipt. On a different
machine, restore the recorded source/evidence/tool identities at their canonical
paths or produce a fresh build and fresh execution receipts. The manifest's
canonical source paths and each report's `source_inputs` identify the required
files; `source-snapshots/` contains their complete bound source bytes.

## Qualification boundary

Only this bounded two-task additive guest is runtime qualified. Default wait4,
default exit, general usercopy, fork, SMP, task-slot reuse, resource reclamation,
and a general scheduler are not established by this result. General runtime
qualification remains false and full Linux acceptance remains **HOLD**. The
positive guest matrix is separate from ordinary native x32/unknown-number
routing tests and from the no-child default-runtime work.
