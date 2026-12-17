# Native TLS GET copyout in the disk-init runtime

`ARCH_GET_FS` and `ARCH_GET_GS` read the fresh user snapshot established by the
authenticated syscall callback and copy its full 64-bit base to user memory.
The frame coordinator classifies the destination and issues a consumed mode:
2 selects the existing 122880-byte owned-memory work root; 3 selects the
8192-byte backing of the two legacy user pages at `[0x600000, 0x602000)`.
The assembly adapter passes the captured frame, the same TLS root and the
exact selected work root to one HIA copyout export. Each result is checked at
full 64-bit width. A handled call rejoins the original callback finish.

The new caller uses the original arch_prctl validator, usercopy planner and
privileged transfer. Their four original objects include the anonymous
ownership provider required by the planner. The caller contributes one
object to the complete 104-object link. Its four userviews records form a
second independently headed `.hia.uabi` block; the original caller's complete
20-record block remains bound. The complete ordered metadata inventory and
every native text are checked against both ELF views.

The owned path requires an admitted eight-byte range before staging the base
and invoking the terminal. Short admitted prefixes fail with `EFAULT` before
any target write. The legacy path bounds the complete eight-byte write to
its two original writable user pages. The owner lifecycle, generation,
frozen SET material and SET completion evidence remain unchanged by GET.
The user snapshot cache is refreshed by the original authenticated entry.

The 103-object predecessor layer is compiled from the current source tree.
Its coordinator includes the new GET dispatch. This layer is not represented
as a byte-identical copy of the earlier published 103-object candidate.
The full runtime contains 41 assembly call sites and retains the original
262144-byte syscall stack and 224-byte callback debt. Its stack analysis must
prove the newly shared pure provider functions against their original
instruction, call-edge, return and stack boundaries.

Acceptance requires the original runtime regression targets, complete binding
and stack refusal controls, original SET behavior with GET now handled, and
separate real-user GET cases on both PC and Q35. Guest tests must observe
actual return registers, copied bytes, surrounding memory, live FS/GS bases,
complete TLS state, original device and filesystem state, and unchanged disk
contents. A static link or host double does not satisfy those guest gates.

The implementation remains within the bound single-BSP, single-initial-task
runtime. Full Linux acceptance, scheduling, task migration and asynchronous
interruption coverage remain separate open requirements.
