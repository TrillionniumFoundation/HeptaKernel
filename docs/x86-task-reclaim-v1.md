# Retired task stacks in a bounded two-slot pool

The [HIA reclaimer](../src/x86_task_reclaim_v1.hepta) extends the
[paired handoff protocol](x86-task-handoff-v1.md). It can return one
16 KiB stack per pair to a fixed pool after both CPUs have acknowledged
retirement from their controller stacks. It never resets a ready word,
reuses a task ID or opens a closed turn.

## Storage and caller contract

The caller supplies three disjoint, page-aligned, mapped regions. The
36,864-byte handoff arena contains the two existing pair pages. A
49,152-byte pool has two slots in pair order, each with a 4 KiB lower
guard, 16 KiB stack and 4 KiB upper guard. Four contiguous 64 KiB
controller stacks occupy 262,144 bytes in CPU order. All storage must
remain allocated throughout the protocol.

The following fields use previously reserved bytes of each pair page.

| Byte offset | Value |
| ---: | --- |
| 16 | Even CPU's acknowledged terminal generation |
| 24 | Odd CPU's acknowledged terminal generation |
| 32 | Registered task stack base |
| 40 | Registered origin of the four controller stacks |
| 48 | Zero while retained, 1 while clearing, terminal generation once free |
| 56 | Free slot base, usable only after observing the matching generation at byte 48 |

The trusted controller must pass the address of a live, aligned local
word as the witness. The module checks that the address lies inside the
named controller stack above its low 128 bytes. This witness is a caller
contract. It cannot authenticate a dishonest caller. The design assumes
one controller per CPU, no unguarded table writers, and no other users
of a stack once both controllers have acknowledged retirement.

## Operations

The arguments and results are unsigned 64-bit values. Zero is a
preflight refusal. It leaves the task stack, guard ranges and metadata
unchanged. All-ones signals an unexpected write conflict during a commit.
Treat the slot as unusable on that result. Partial changes after an
out-of-contract concurrent write are possible.

| Operation | Arguments | Successful return |
| --- | --- | --- |
| f0, bind | arena, length, CPU, pool, pool length, controller origin | Stack base |
| f1, acknowledge | arena, length, CPU, generation, pool, witness | Terminal generation |
| f2, reclaim | arena, length, CPU, generation, pool, witness | Cleared slot base |

1. The even controller binds the slot under the first acquired turn
   after initialization and before taking the first ticket. The HIA
   checks the pristine SP, stack bounds, generation and fresh fields.
2. The final owner returns to its controller stack and retires through
   the ready and handoff modules. For generation G the closed phase must
   equal 8 × G minus 4. The published SP must be zero. The ready word
   must name slot 1 at G with only the retired flag and no owner.
3. Each CPU acknowledges G once, after its last possible stack use.
   Both controllers must agree on the registered stack geometry and
   exact generation. All other ready and metadata rows must be empty.
4. Only the receiving CPU, whose parity differs from G, may reclaim.
   It revalidates the terminal state and requires both acknowledgements.
   A locked compare and exchange reserves the slot before the first
   destructive write. The module clears exactly 2,048 stack words and
   the four retired row words. It publishes the free base before the
   final generation. The CPU peaks, acknowledgements, closed phase,
   registration and retired ready word remain intact.

This is a two-slot return protocol. General physical page release, reuse,
external stack pins, asynchronous readers and preemption are outside it.

## Native validation

~~~sh
python3 -IB tests/test_x86_task_reclaim.py --compiler "$K"
~~~

The [host test](../tests/test_x86_task_reclaim.py) compiles and links the
real HIA handoff, ready, selector, updater and reclamation objects.
It constructs aligned private allocations, models 1, 2, 3, 16 and 17
visits with both acknowledgement orders, and checks the entire allocation
after every rejection and successful clear. Across 156 turns it verifies
20 returns totaling 327,680 scrubbed bytes and 2,124 unchanged-memory
refusals. The controls include current owners, live generations, missing
or repeated acknowledgements, wrong slots and witnesses, overlapping
ranges, altered terminal words, occupied sibling rows and repeat release.
No host execution stack is used as pool storage.
