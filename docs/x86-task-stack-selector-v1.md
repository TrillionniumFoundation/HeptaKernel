# Cooperative task stack selection

[The HIA selector](../src/x86_task_stack_selector_v1.hepta) joins a held
[ready-set ticket](../src/x86_ready_set_v1.hepta) to one of 64 pinned task
stacks. It returns a saved stack pointer as data. It never touches the
stack bytes or changes the CPU's stack register.

## Linux reference and scope

Linux v7.3.4 [task stack helpers](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/sched/task_stack.h)
describe downward growth, the end-of-stack word and the lifetime requirement
for another task's stack. The [x86-64 page definitions](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/include/asm/page_64_types.h)
give 16 KiB with 4 KiB pages and no KASAN stack increase.
[Task creation](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/fork.c#L908-L965) sets the stack end magic
and accounts the allocation. [Scheduler completion](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/sched/core.c#L5417-L5433)
drops the departed task's stack reference after the switch.

This bounded profile assumes task metadata lives outside the stack and
reserves the lowest eight bytes. It samples downward stack depth at the
saved SP. It does not inspect the magic word, account physical allocation,
provide a reference-count protocol or decide when a stack can be freed.
The caller owns all lifetime and synchronization decisions.

## ABI

Both public entries use six unsigned 64-bit arguments in this order.

| Argument | Meaning |
| --- | --- |
| ready | Address of the ready set |
| ready_bytes | Exactly 512 |
| table | Address of the context table and CPU samples |
| table_bytes | Exactly 2,560 |
| ticket | Unchanged positive result of ready-set f2 |
| cpu | CPU number from 0 through 63 |

Each entry returns zero on refusal and the selected unsigned saved SP on
success. Selector `f1` inspects only. Selector `f0` also raises one CPU's
sampled peak with a compare-and-exchange if the current sample is larger.
A conflicting peak update refuses. Neither entry creates or releases a
ticket. Linkers combining the two standalone objects must give their
public `fN` symbols distinct names.

| Byte offset in table | Width | Value |
| --- | ---: | --- |
| 32 × (task − 1) + 0 | 8 | Generation, equal to ticket shifted right 24 |
| 32 × (task − 1) + 8 | 8 | Page-aligned base |
| 32 × (task − 1) + 16 | 8 | Exclusive top, base plus 16,384 |
| 32 × (task − 1) + 24 | 8 | Saved SP, eight-byte aligned |
| 2,048 + 8 × cpu | 8 | Maximum sampled top minus SP, initially zero |

The ready word at index `task - 1` must match the complete ticket before
and after the table scan. Bits 0–7 must be zero. Bits 8–15 encode task
1–64, bits 16–23 encode CPU plus one and bits 24–62 encode generation
2 through 2^39 − 1. The initial generation 1 precedes the first claim.
The selected row must already carry the generation of this claim. The
caller must bind that generation to a validated saved context before
selection. Every unused row is entirely zero. Other registered rows may
still carry generation 1.

The ready set and table must be writable, mapped, eight-byte aligned and
disjoint. Atomic observations use locked compare-and-exchange, including
on the inspection path. Address ranges must fit one canonical half of
the four-level x86-64 address space without wraparound. All live stack
ranges must be pairwise disjoint and separate from both input arrays.
The selector accepts adjacent ranges. It checks every live SP from base
plus eight through top minus eight. It leaves the actual switch frame
layout, additional headroom and executable target checks to the caller.

Keep the selected ticket held, the table stable and the backing storage
pinned across the call and subsequent use. The two ready observations
cannot prevent a later release. The CPU's peak slot must have a single
writer. The full scan has at most 2,016 pairwise comparisons.

## Deterministic host validation

~~~sh
python3 -IB tests/test_x86_task_stack_selector.py --compiler "$HIA_COMPILER"
~~~

The test compiles each HIA module twice with the locked kernel-tlb compiler,
checks both object identities and loads them as separate native libraries.
An independent model sorts the intervals and compares the result and the
complete guarded memory image after inspection and accounting.

Two runs produced identical reports. Of 33,714 cases, 11,599 were accepted
and 22,115 refused, for 67,428 native selector calls. The tests include
all 4,096 task/CPU pairings via genuine ready-set claims, 64 coexisting
claims, sleep and wake, stale generations, all pairs of colliding stacks,
upper-half addresses and 12,000 deterministic randomized cases.
Calls are serial. The pinned object's direct-call frame bound is 6,352
bytes for each entry including the caller's return address. Interrupts
and the caller's own stack use are outside this bound. This host-only
result gives no guest-switch or full Linux qualification.
