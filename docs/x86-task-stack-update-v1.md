# Cooperative task stack metadata updates

[The HIA writer](../src/x86_task_stack_update_v1.hepta) uses the same
2,560-byte table as the [stack selector](x86-task-stack-selector-v1.md).
It writes metadata only. Stack addresses are opaque integers. Neither
entry reads a frame, writes a return address, switches tasks or releases
ownership.

## Frame convention

The pinned Linux v7.3.4 [inactive_task_frame](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/include/asm/switch_to.h)
has seven eight-byte words on x86-64. Six saved registers precede the
return address. BP and the return address occupy offsets 40 and 48.
[copy_thread](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/kernel/process.c)
initializes a new thread's saved stack position separately from CPU
selection. This profile borrows the inactive frame size. It does not
implement Linux fork frames or register restoration.

For a regular System V call, the caller's 16-byte aligned SP moves down
eight bytes for the return address and another 48 for saved registers.
The suspended SP therefore has remainder **8 modulo 16**. A pristine
frame may use either eight-byte alignment. For a first return directly
into a task function, starting at top minus 64 leaves SP at top minus
eight after consuming the 56-byte frame.

## API and ordering

All arguments and return values are unsigned 64-bit words. Use distinct
symbol aliases when linking the three standalone modules together.

| Call | Preconditions | Successful return |
| --- | --- | --- |
| `f0(table, 2560, task, base, pristine_sp)` | Task 1–64, completely empty row, separate stack | 2 |
| `f1(table, 2560, ticket, cpu, old_sp, suspended_sp)` | CPU 0–63, current ticket shape, exact row generation and prior SP | Next generation |

1. Start from a zeroed table. The [ready set](../src/x86_ready_set_v1.hepta)
   creates generation 1. Initialize the task's row before making its first
   claim available to other callers. Its expected first claim is generation 2.
2. Select through the ready set's `f2`, then use the selector to check the
   held ticket and sample the selected SP. Preserve that SP for the writer.
3. After switching away from a resumable task, keep its ticket held. Use
   the writer's `f1` to store the suspended SP and increment the expected
   generation. The old ticket can no longer select this row.
4. Only after a successful update may the caller commit the resumable
   release with the ready set's `f3`. A failed release requires separate
   recovery. A terminal retirement has no next context to publish.

The caller must provide **exclusive table access** and hold stable writable
memory. It is responsible for genuine ticket ownership, CPU serialization,
stack lifetime and checking the stack against the separate ready array.
A table-only function cannot authenticate the live ready word. The writer
checks the ticket encoding and exact generation. It rejects a generation
that would overflow the ready set's 39-bit counter.

All occupied rows require disjoint canonical 16 KiB spans, 4 KiB base
alignment and no overlap with the table. SP must leave at least one word
at the bottom and 56 bytes at the top. All admission checks precede the
first metadata change. A successful row reservation marks the generation
with all ones, updates the validated fields, then publishes the new
generation last. The marker is outside the valid generation range. The
per-word operations rely on the caller's exclusion throughout publication.
They provide no concurrent multiword transaction or fault recovery.
A zero return leaves every byte unchanged. CPU peaks are preserved.

## Native validation

~~~sh
python3 -IB tests/test_x86_task_stack_update.py --compiler "$HIA_COMPILER"
~~~

The deterministic host test compiles each of the three HIA modules twice
and checks pinned native object identities. The independent interval model
checks all 2,049 word offsets from the exclusive top to the stack base,
canonical boundaries, ticket bits, generation exhaustion, damaged peers
and 4,096 synthetic inputs. Two runs produced byte-identical reports.

The writer accepted 6,973 operations and refused 7,695. Each operation
checks the entire table, adjacent ready set and guard words. The composed
test rotates all 64 tasks across all 64 CPUs. It exercises 4,096 real
claims, 4,032 suspension updates, 4,032 refused replays, sleep, wake
and retirement. The selector accepted 4,608 cases and refused 8,640.
One MiB of stack backing plus alignment padding remained unchanged.

The pinned direct-call frame bounds including the caller's return address
are 4,864 bytes for admission and 5,040 for suspension. Interrupts,
caller frames and guest execution remain outside this host-only check.
