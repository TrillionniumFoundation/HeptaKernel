# Scheduler and timer adoption of pure time predicates

Reviewed snapshot: `e7bb9ead68ef966867e647d4b88ce76460b3c34b` on `codex/hia-shared-vm-8180`.

**No incorrect u64 wrap or timer-order comparison was found in the reviewed paths. No HIA correction is proposed.** The current code deliberately uses nonwrapping generations, bounded task indices, or nondecreasing clock epochs. Substituting modular comparisons would change those contracts.

## Exact source findings

| Source at the reviewed commit | Exact function / block | Conclusion |
| --- | --- | --- |
| [x86_two_task_preemption.hepta](https://github.com/TrillionniumFoundation/HeptaKernel/blob/e7bb9ead68ef966867e647d4b88ce76460b3c34b/src/x86_two_task_preemption.hepta), blob `7cdc0c5cc7e1cf2d89fe6884ee377486170be98b` | `f12/start,publish`; `f13/start,publish` | `f12` rejects `prior == UINT64_MAX` before adding one. `f13` requires an even delivered tick at least two before subtracting two. These are CAS generation invariants. |
| [x86_native_ready_bitmap.hepta](https://github.com/TrillionniumFoundation/HeptaKernel/blob/e7bb9ead68ef966867e647d4b88ce76460b3c34b/src/x86_native_ready_bitmap.hepta), blob `812fd7d44ac55100673a2645baef756902201904` | `f0/start,width,step,probe,advance` | Count is 1..64, current is below count, and all candidate bit indices are 0..63. The circular index transition is modulo task count, not timer wrap. |
| [disk_init_timer_irq.hepta](https://github.com/TrillionniumFoundation/HeptaKernel/blob/e7bb9ead68ef966867e647d4b88ce76460b3c34b/src/disk_init_timer_irq.hepta), blob `ecf1208ce03dda6bab6c8d9d286df15e0dfa0957` | `f0/state_words,capacity,rearm` | After checking `arms == ticks + 1`, capacity requires `ticks < 18446744073709551614`. Both later increments are exact. |
| [disk_init_timer_start.hepta](https://github.com/TrillionniumFoundation/HeptaKernel/blob/e7bb9ead68ef966867e647d4b88ce76460b3c34b/src/disk_init_timer_start.hepta), blob `574184ef562945c72f9fdc943a6aca8ce334d780` | `f0/empty,arm` | The entire state must initially be zero. Startup publishes arms=1 and leaves ticks=0, establishing the IRQ invariant. |

The disk IRQ's last admitted input is ticks=`UINT64_MAX-2`, arms=`UINT64_MAX-1`; its output is ticks=`UINT64_MAX-1`, arms=`UINT64_MAX`. Further service returns status 75 before rearm or counter writes. A malformed wrapping pair ticks=`UINT64_MAX`, arms=0 can satisfy the earlier modular equality but still fails capacity. The [source-bound ABI](https://github.com/TrillionniumFoundation/HeptaKernel/blob/e7bb9ead68ef966867e647d4b88ce76460b3c34b/compatibility/disk-init-timer-abi.json) explicitly says `counter_wrap_allowed:false`.

Other comparisons in the preemption module are also bounded: calibration widens u32 counts before arithmetic; PIT count is at least 1024 before subtracting its 1024 tolerance; the polling budget is 1..2^30 and stops when its decrement reaches zero. They do not compare absolute deadlines.

## Existing clock policy

The relevant clock functions in [net_e1000_pit_clock.hepta](https://github.com/TrillionniumFoundation/HeptaKernel/blob/e7bb9ead68ef966867e647d4b88ce76460b3c34b/src/net_e1000_pit_clock.hepta), blob `f7753eeab44fffaecd266a9755c780490ff71a3c`, establish active epoch < quota <= 512. The IRQ increments to at most 512 and stops at quota. The reader requires active state and refuses pending hardware observations. The corresponding admission/read bodies in [net_tcp6_retransmit_clock.hepta](https://github.com/TrillionniumFoundation/HeptaKernel/blob/e7bb9ead68ef966867e647d4b88ce76460b3c34b/src/net_tcp6_retransmit_clock.hepta), blob `159cbf64b48c27cefb5fa7c35f1388cea6c756b0`, are unchanged.

The pure consumer [net_tcp6_retransmit.hepta](https://github.com/TrillionniumFoundation/HeptaKernel/blob/e7bb9ead68ef966867e647d4b88ce76460b3c34b/src/net_tcp6_retransmit.hepta), blob `2a160dcc870cb3fcc5f96ab127408d31d6c0bc4e`, has these exact guards:

- `rt_main/start`: input epoch <18446744073709551600, excluding clock sentinels.
- `rt_valid/start`: armed epoch <= last admitted epoch.
- `rt_main/clock`: current epoch >= last admitted epoch.
- `rt_main/deadline`: only after those gates, subtract armed epoch and compare with `rt_epochs(RTO)`.

Consequently, the apparent wrapping subtraction cannot underflow on an admitted path. Rollback refusal is intentional.

The threshold table 22,42,82,163,325,649,1215 for RTO 1,2,4,8,16,32,60 seconds equals `ceil(RTO * 1193182 / 58976) + 1`. The extra epoch preserves the partly elapsed first-window allowance in the existing [clock contract](https://github.com/TrillionniumFoundation/HeptaKernel/blob/e7bb9ead68ef966867e647d4b88ce76460b3c34b/docs/net-pit-clock-native.md). The 32s/60s thresholds exceed the finite 512-record provider capacity; the contract already disclaims liveness beyond clock exhaustion. This is a bounded-profile limitation, not a wrap defect.

### Why a blanket substitution would be wrong

For the pure consumer's admitted scalar epoch domain:

| last epoch | current epoch | Ordinary current >= last | Hypothetical time_after_eq64(current,last) |
| ---: | ---: | --- | --- |
| 18446744073709551599 | 0 | false: reject rollback | true: would treat rollback as a small forward wrap |
| 0 | 9223372036854775809 | true | false: would reject a forward gap above half a cycle |

The hardware provider itself cannot reach these large examples. They distinguish the existing pure consumer contract, which also deliberately supports near-UINT64_MAX arithmetic, from modular ordering.

## Useful adoption path

The qualified pure `native_linux_time_after_eq64(now,deadline)` is suitable for a **separately specified future wrapping-deadline owner**. Its contract must bound both relevant deadline distance and the maximum allowed observation gap to strictly below 2^63, reject invalid clock observations before comparison, and define whether equality means due. Exact half-cycle behavior must remain explicit.

Such an owner can produce ready decisions that feed the existing bitmap selector. It does not replace the selector's index arithmetic, the preemption CAS generation checks, the IRQ overflow gate, or the current TCP rollback gate. A stable time sample and coherent readiness publication are separate caller obligations.

At this reviewed snapshot, `src/linux_time_predicates.hepta.in` is absent from the pinned src tree. Its separately reviewed source blob `19fa2ecba1161d327b310280e9103b04ff422fdf` supplies the new component; this note makes no claim that a scheduler already calls it. Any future caller needs exact typed object binding and its own finite validation. No new state layout, IRQ route, runqueue mutation, source patch or build activation is supplied here.

## Finite arithmetic plan, not executed

A focused future pure-policy check can cover:

1. Counter guards: 0,1,2 and the final four u64 values; independently check rejection before any modeled increment/subtraction and preservation of the ticks/arms relation.
2. All seven RTO thresholds at difference threshold-1, threshold and threshold+1, with origin zero and a near-maximum representable origin. Expected thresholds come from integer cycle arithmetic, not the source table.
3. Equal epochs, rollback by one, both large-gap counterexamples above, and both clock sentinels.
4. For a new wrapping-deadline contract only: equality, deadline±1, wrap through zero, and half-cycle-1/half-cycle/half-cycle+1, using an ordered-difference oracle.

These are scalar or state-model cases; they need no guest, privileged operation or original campaign replay. They are a plan, not actual test results. Existing disk timer documentation explicitly leaves dynamic overflow/stale-state refusal unexercised, and this review does not upgrade that evidence.

## Review scope

The four requested HIA sources were read completely. Additional network review was limited to clock admission, counter publication/read, and the pure retransmission time-policy functions. Complete 13 input files, 277,935 bytes, were retrieved and hashed; unrelated packet-processing functions were not requalified. The source manifest records every exact identity.

Reviewer executions: 0 HIA compiler, 0 native/privileged subject, 0 guest, 0 existing campaign replay. No refs moved.
