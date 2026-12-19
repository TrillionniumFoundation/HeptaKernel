# Exact deadline admission for the rolling-clock TCP caller

This independent source candidate checks headroom when the existing TCP state machine is about to establish an active timer. Its only export is `native_tcp6_retransmit_clock_sample_bound(owner:readbuf, output:mutbuf, timer:mutbuf) -> u64`, in `src/net_tcp6_retransmit_clock_sample_bound.hepta.in`.

The profile stays `hepta.hia.program.kernel-buf.v1`. The three views occupy six public scalar words under the existing source-level view ABI. The clock address remains the internal constant 5373952. No default fixture or owner route changes, and this candidate has not been compiled or called.

## The missing transition check

A normal f13 sample establishes E < L. It does not by itself establish E + T(RTO) < L. An otherwise valid TX_DONE arm at E = L - 1 with RTO 1 would require another 22 epochs, while the unchanged terminal phase does not permit a normal sample at E == L.

The existing prepare_for_deadline initializer checks a caller-supplied latest origin and configured RTO at preparation. Its conditional contract remains valid. The new entry checks the two subsequent state transitions that create an active deadline.

| Path | Exact RTO used | New check location |
| --- | --- | --- |
| Validated TX_DONE ticket, timer phase 2 | Current validated timer[56,64) | arm_headroom, before the first original phase store |
| Valid ACK advance whose future phase is 1 | The exact RTO selected by the original ACK write block | After original advance/generation validation, before its first ticket store |

ACK future phase is 1 precisely when owner UNA differs from owner NXT and owner NXT equals old timer NXT. Future phase 0 or 2 goes directly to the unchanged write block. Equal-UNA/equal-NXT quiet remains unchanged.

The ACK future RTO is 4 exactly when timer flag 37 equals 1, owner phase 4 differs from 1, and old RTO is below 4. Otherwise it is old RTO. The new block calculates this before committing. The original 2394-byte write block then performs its original reads and stores in the original order; the original 432-byte arm block is also unchanged. Equality of repeated reads requires stable owner/timer data and physical nonaliasing.

## Exact integer predicate

Let M = 18446744073709551598 and MAX = 18446744073709551615. The unchanged rt_epochs normalizes exact RTO values 1, 2, 4, 8, 16 and 32 to themselves; every other u64 value maps to 60.

```text
T(rto) = 1 + floor((normalize(rto) * 1193182 + 58975) / 58976)
```

| Normalized RTO | Required epochs |
| --- | ---: |
| 1 | 22 |
| 2 | 42 |
| 4 | 82 |
| 8 | 163 |
| 16 | 325 |
| 32 | 649 |
| 60 | 1215 |

The complete 837-byte minimum_epoch_limit function returns P = E + T + 1 when E <= M - T - 1, otherwise MAX. The new helper rejects MAX before reading L, then accepts exactly when P <= L.

For every admitted 1 <= L <= M, acceptance is equivalent to the mathematical inequality E + T < L. For sufficiency, E + T + 1 <= L <= M implies the helper's guard. For necessity, accepted P is exactly E + T + 1. P == L is accepted: the deadline is L - 1, strictly before the terminal epoch.

All accepted arithmetic is non-wrapping. Normalization bounds multiplication plus bias by 71649895, the divisor is the positive constant 58976, and 22 <= T <= 1215. The helper's subtractions are nonnegative and its accepted addition is at most M. The ABI's seven BigInt rows are calculations on this written formula, not HIA execution.

This is not a global RTO-60 policy. The guard uses the RTO of the actual transition. It introduces no deadline refusal into quiet paths or prospective phase-zero/phase-two writes.

## Preserved behavior and refusal values

All 24 complete sample v2 bodies remain byte-for-byte. Five functions are appended: the new entry, rt_main_bound, rt_sync_bound, rt_deadline_room, and the complete minimum-limit helper. rt_epochs has only one definition.

The new entry retains owner length 640, output length at least 586, timer length 160, and operation 1..3 checks before its single f13 call. It preserves full-u64 clock errors, owner/timer/output order when calling TCP, and zero extension of the TCP u32 result. It does not write timer offset 8.

A new deadline refusal returns 4294967295, the old TCP bad value zero-extended to u64. It happens before any TCP store. Shape/operation refusal and clock error can instead return 18446744073709551615; clock busy retains 18446744073709551600. No new u32 error code is introduced.

The two new private variants add privilege/atomic effect declarations. The limit reader's declaration does not imply a hardware-atomic load: unchanged irq_load uses two separate 32-bit reads.

## Necessary continuation conditions

The original IF-clear, sole-BSP, initialized PIC/PIT/clock, normal-memory and ownership conditions remain necessary. Clock header and L must be stable from f13 admission through the added limit read. Owner and timer bytes must remain stable across validation, prospective reads and the preserved write block.

The whole 114816-byte clock reservation must be physically disjoint from owner, output, timer, code and active control/stack storage; the old view disjointness requirements remain. Numeric offsets do not establish physical separation. No concurrent or asynchronous actor may change the relevant data.

New headroom refusal preserves TCP memory under these conditions. The whole invocation can already have effects: f13 may write PIC/PIT commands, increment read/busy counters, or publish its last sample. Normal f13 does not advance epoch. IRQ progress, the two independent 1048576 read budgets, future sample delivery and actual device behavior are not proved by this check.

This entry checks newly established phase-one deadlines. It does not repair an active timer imported from an old caller or compensate for a later change of L. Propagating a whole-state invariant additionally requires an initially supplied phase-one timer to satisfy origin + T(RTO) < the same stable L. Phase 2 can wait for transmission; its later TX_DONE arm is checked when it creates phase 1.

## Saved source relationships

source-derivation.json contains the export-header replacement, all 24 original identities, appended function order, nine ordered variant edits with exact inverse, two unchanged write blocks, and complete helper/rt_epochs equality.

One new finite V8 string inspection checked the fixed candidate: 29 functions, 184 blocks, 1741 operations, 286 typed calls, 221 edges and 612 edge arguments. It checked function-local SSA and local uses, call signature/effect inclusion, block argument types, and 379 operations in the five added bodies. Its complete text and returned relationships are saved. It does not interpret HIA, model hardware instructions, import a project parser, or call any old method. No negative-control campaign was added.

The existing kernel-buffer source chain is referenced through sample v2's frozen ABI basis. New compiler output, object identity, machine ABI, default integration, hardware behavior and whole-system completion remain unobserved.
