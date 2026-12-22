# Native default-frame PIT capture and scheduling decisions

The additive default-frame authority now passes **11,779 actual native owner
calls**, including **3,696 PIT-capture entries**, while retaining every original
default-authority function body. The host campaign checks **52,601,220 payload
bytes**, **7,383,552 guard bytes** and **3,080 retained-root uses**. A separate
saved replay verifies the same complete records and adds no subject execution.

The [retained evidence](../validation/default-task-authority-pit-v2-20261222/README.md)
contains the complete three-object native build, all original reports, both
compiler outputs for every object, the complete deterministic case inventory and
every before/after root in the compressed journal. Full Linux acceptance remains
`HOLD`. This campaign qualifies native ordinary-buffer state transitions;
actual hardware entry, selected CR3/frame restoration and default-image adoption
retain their own execution requirements.

## Implementation and retained behavior

`src/default_task_authority_pit_v2.hepta` is an explicit alternative object for
the ordinary default-task authority. It retains all **36 original function
bodies and seven original exports byte-for-byte**, together with the same three
imports. Two functions are added: a PIT observation validator and
`native_default_task_pit_capture_v2`. The deterministic author reconstructs the
old source exactly by removing the two additions and reversing the export-list
extension. The original source and its consumers remain available unchanged.

The source ABI is separately versioned, while its compatible authority state
retains the original 1,408-byte layout, magic and layout version. The new object
is selected as an alternative to the old caller, not linked alongside another
object defining the same seven symbols. Both complete original raw-wait and
terminal-owner objects remain in the admitted graph with all five original
provider exports.

Six real empty-PATH compiler invocations produce three identical object pairs.
The unchanged capacity-24 native admission gate accepts **three objects,
17 ABI records and four external relocations**. Complete original and linked
text, all declared call targets and all ordered ABI bytes are compared. Every
one of the 13 exported call graphs is analyzed under the original stack rule:

```text
3 * (8 + complete_export_stack_bound) + 4096 <= 65536
```

The new PIT export requires 41,680 bytes. The graph maximum remains 53,872 bytes
for the retained dispatch export, within the unchanged 65,536-byte reservation.
These are complete standalone graph bounds; a runtime image must still measure
its own full boot, fault, syscall and IRQ paths.

## New entry and observation contract

```text
native_default_task_pit_capture_v2(
    raw: readbuf[160],
    hardware: readbuf[112],
    authority: mutbuf[1408]
) -> selected slot 0/1, or full-width negative component error
```

The 160-byte input uses the existing default frame order:

```text
R15 R14 R13 R12 R11 R10 R9 R8 RBP RDI RSI RDX RCX RBX RAX
RIP CS RFLAGS RSP SS
```

CS is `0x43` and SS is `0x3b`. Interrupt capture preserves arbitrary interrupted
RCX and R11; it does not impose the syscall-only relations RCX=RIP and
R11=RFLAGS. Valid user RSP values need not be 16-byte aligned.

| Witness offset | Field | Required relationship |
| ---: | --- | --- |
| 0 | Version | 1 |
| 8 | Entry kind | 2, PIT |
| 16 | Actual CR3 | Current protected task record |
| 24 | Actual TSS.RSP0 | Protected IRQ stack top |
| 32 | Actual TSS.IST1 | Protected fault stack top |
| 40 | Actual TR selector | 32 |
| 48 | Active kernel GS base | Protected kernel descriptor |
| 56 | Inactive user GS base | 0 |
| 64 | FS base | 0 |
| 72 | Raw frame address | IRQ stack top minus 160 |
| 80 | Direct callback-entry RSP | IRQ stack top minus 168 |
| 88 | Kernel RFLAGS | Bit 1 set; IF and DF clear |
| 96 | FS selector | 0 |
| 104 | GS selector | 0 |

The callback-entry offset is derived from the retained native IRQ dispatch:
the five hardware words and 15 GPR pushes occupy 160 bytes, followed by the
direct callback CALL's eight-byte return address. It denotes the actual
callback entry before its prologue. A fixed privileged wrapper must bind that
observation to the emitted entry, the actual registers and protected storage.
Passing matching integers to this ordinary function is not hardware provenance.

## Refusal order and selection

The owner first checks all exact root extents, then the original complete
authority invariant. It requires a settled selected RUNNING task whose action
equals its slot, checks the full-width capture serial for exhaustion, and
validates the interrupt observation and complete default frame. Every refusal
through this point preserves every root.

After admission it saves all 160 frame bytes and advances the serial once. It
selects the other slot only if that slot is RUNNABLE. Otherwise it retains the
current RUNNING task. The unchanged selection helper updates the departing and
destination run states, selected slot, action and ready bitmap together.
WAITING, ZOMBIE and REAPED tasks cannot become destinations. No wait or terminal
provider is invoked by the PIT path itself, and its 0/1 result is a selection
action rather than a Linux syscall return value.

## Actual native campaign

| Entered export | Completed native calls |
| --- | ---: |
| init | 2,266 |
| syscall capture | 1,128 |
| dispatch | 855 |
| cleanup finish | 923 |
| wake | 744 |
| selected frame | 1,806 |
| legacy finish | 361 |
| PIT capture | 3,696 |
| **Total** | **11,779** |

The campaign retains all 7,827 cases from the original authority regression and
adds 3,952 entries. Sixteen continuous histories use the same actual allocations
through init, PIT selection, syscall handling, blocking wait, cleanup, wake and
reap. The other cases cover every byte of the input frame, hardware observation
and authority, all nonsettled phases, full-width serial boundaries, incorrect
entry geometry, arbitrary live RCX/R11 and valid unaligned user stacks.

The independent oracle constructs byte-level predictions without interpreting
HIA or supplying replacement subject functions. The harness calls the actual
admitted library from a fully sealed memfd, checks all 130,805 loaded text bytes
between calls and compares complete allocations including guards and tails.
Every attempted call and completed return is retained in the ordered journal.
The original provider bodies execute when reached by the old owner routes;
their call counts are not separately instrumented or inferred from model paths.

Nineteen offline tests check the source derivation, contracts and complete-trace
reader, including semantic corruption, guard changes, overlapping allocations,
missing returns and incorrect declared lengths. Their executions are distinct
from the 11,779 HIA calls. The full saved replay performs zero new native owner
calls and zero guest boots.

## Reproduction

Use a fresh output root and the existing pinned core and disjoint compilers:

```sh
make default-task-authority-pit-v2-all \
  PIT_V2_ROOT=build/default-task-authority-pit-v2-fresh \
  PIT_V2_CORE_COMPILER=/absolute/path/to/core/native-compiler \
  PIT_V2_DISJOINT_COMPILER_DIR=/absolute/path/to/disjoint-compiler
```

The aggregate target serializes source/offline checks, native compilation,
actual host execution and saved replay. Each stage is also available directly:

```sh
make check-default-task-authority-pit-v2-source
make build-default-task-authority-pit-v2-native
make test-default-task-authority-pit-v2
make verify-default-task-authority-pit-v2-saved
```

The latter three use the same compiler and root variables. Existing outputs
can be verified without a build or subject call by selecting their exact report
and host directory:

```sh
make verify-default-task-authority-pit-v2-saved \
  PIT_V2_NATIVE_REPORT=build/default-task-authority-pit-v2-637657-r1/report.json \
  PIT_V2_HOST_ROOT=build/default-task-authority-pit-v2-host-637657-r1
```

These entry points add no prerequisite to the default runtime or default test
dependency graph. The recorded reports preserve the original source closure
and absolute execution locations; publication of this documentation and the
Makefile entry points does not relabel their original inputs.

## Remaining runtime work

The guest integration must execute a fixed privileged observation producer,
authenticate actual CR3/TSS/GS and the selected saved frame, acknowledge/rearm
the real IRQ, and restore the destination through an explicitly bound return
contract. Both roots must preserve protected kernel storage and entry stacks.
Physical task leases, the full default syscall bridge, nonzero TLS ownership,
resource reclamation, fork/clone, SMP and selection of a newly qualified default
image remain separate requirements. The host results contribute no physical
interrupts, guest task switches or default-runtime acceptance.
