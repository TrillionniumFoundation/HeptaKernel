# Mapped-page wait status in the CPL3 task pair

The version-two HIA task-pair owner accepts a wait4 status pointer anywhere that
four bytes fit in the parent's admitted 4,096-byte data page. The original
version-one owner and its ABI remain available unchanged. This successor keeps
all three public entry signatures and the full original raw-wait planner and
four-export terminal owner. Its ordinary graph remains three complete native
objects, twelve ABI records and four external relocations.

## Executed syscall path

`native_task_pair_syscall` uses the protected selected task, saved syscall frame,
parent/child relationship and existing terminal ledger. It now admits NULL or
addresses from `0x600000` through `0x600ffc`, inclusive. The four little-endian
status stores use the admitted pointer minus `0x600000`; alignment is unnecessary.
The supplied mutable page remains the supervisor-only alias for the actual parent
page under both address spaces. The existing configuration's status address stays
`0x600100` so the original boot configuration and frame contracts are preserved.

Both existing wait serializations use this path: an already waitable child is
consumed immediately, while a blocking parent retains its actual saved pointer
until the child exits and the parent continuation resumes. Only an actual child
result with a non-NULL pointer performs the four stores. WNOHANG without an event,
ECHILD and NULL output preserve the page. The original raw planner runs before
range admission; an unsupported range or non-NULL rusage is refused before event
consumption. Normal byte-copy completion does not promise rollback from a
hardware exception.

The ABI contains four exact replacements that reconstruct the entire new HIA
source from the fixed original owner. Every unlisted source byte remains equal.
The stable-state authority check admits the same complete four-byte range for a
blocked parent's pending pointer and still requires that pointer to equal the
saved parent syscall frame's RSI. This keeps continuation validation consistent
with initial wait admission while retaining the frame binding.
The retained original provider fixtures explicitly select the qualified v1 graph;
the unrelated waitid family's fifth owner export is not silently substituted.

## Qualification

The strict builder compiles every complete object twice using the released HIA
Disjoint producer, validates all twelve records through the capacity-24 prelink
gate, binds the complete final text and metadata, and checks all eight exported
stack graphs against `3 * (bound + 8) + 4096 <= 65536`.

The image campaign has eighteen cases on both PC and Q35. It preserves all eight
original wait/exit parameter combinations and adds both event orders at offsets
9, 259, 2,047 and 4,092, plus two NULL-output cases. Each case also executes
getpid, gettid and getppid in both actual CPL3 tasks through the existing HIA
identity branches. These identity branches are previously implemented behavior;
this campaign supplies additional actual execution coverage.

The host campaign executes 144 complete task histories over eighteen offsets or
NULL, both event orders and four exit values. It uses distinct nondefault task
identities for each history, validates all authority bytes and page bytes against
an independent oracle, and checks six numeric range or rusage refusals without
dereferencing those user addresses. Its 1,956 actual native calls use allocated,
guarded roots; saved observations can be replayed without subject execution.

Every image retains all nineteen native objects and the unchanged boot, fault,
syscall and IRQ stack reservations. The full original CFG and stack checker is
used with the successor's exact physical-output binding. Full frame, authority
and page traces are compared with an independent oracle. QMP observations happen
after the guest's ordinary completion halt and perform no guest memory writes.

Run the independent entry point with explicit existing producer paths:

```sh
make -f tools/task_pair_mapped_status.mk test-task-pair-mapped-status \
  HEPTA_COMPILER=/path/to/core/native-compiler \
  HEPTA_LINK_DISJOINT_COMPILER_DIR=/path/to/disjoint \
  QEMU=/path/to/qualified-qemu \
  TASK_PAIR_MAPPED_STATUS_OUTPUT=/path/to/fresh/output
```

A source or native-build result alone does not qualify a guest. The frozen reports
from a completed run identify actual compiler, host and guest execution counts.
This remains the existing bounded isolated two-task runtime: default disk-init
scheduling, general faultable usercopy, fork, slot reuse, resource reclamation and
full Linux acceptance require their own integration.
