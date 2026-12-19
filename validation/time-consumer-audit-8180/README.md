# Targeted HIA time-consumer audit

Fixed source snapshot: `e0e75b5f9fc88ea1f99288e4540a3e98a42180bd`, tree `d99a404a4da3aa00df187073a01b2f527d92d6ad`.

**Result: no direct replacement by the new ns-to-time-pair library was found in the inspected actual HIA consumers.** The concrete elapsed-time consumer is the TCP retransmission deadline path. It operates in conservative PIT epochs. The proposed follow-up is a new, bounded arithmetic conversion from two successful PIT epoch snapshots to an elapsed lower-bound timespec64; that source has not been created.

This audit fetched and verified 24 complete file identities, totaling 419,168 bytes, then read the relevant functions and ABI/oracle sections. `read-inputs.json` fixes every input. `audit.json` distinguishes complete semantic reads, selected-block reads, and whole-file string scans. The 499-name source directory was used to locate candidates; no repeat whole-repository source scan was performed. No kernel source was changed, and no compiler, HIA, project Python, native or guest code was executed.

## Existing call relationships and ABI

| Path and actual relationship | Current unit / ABI | Consequence for ns-pair adoption |
| --- | --- | --- |
| [net_tcp6_retransmit.hepta](https://github.com/TrillionniumFoundation/HeptaKernel/blob/e0e75b5f9fc88ea1f99288e4540a3e98a42180bd/src/net_tcp6_retransmit.hepta): `tcp6_retransmit -> rt_main/deadline -> rt_epochs` | Top entry accepts owner640, output>=586, timer160 and returns u32. Private `rt_epochs(u64)->u64 effects()` converts admitted RTO seconds to a required epoch difference. | A 16-byte-output function with write effects cannot directly replace this pure scalar helper. |
| [net_e1000_pit_clock.hepta](https://github.com/TrillionniumFoundation/HeptaKernel/blob/e0e75b5f9fc88ea1f99288e4540a3e98a42180bd/src/net_e1000_pit_clock.hepta): `f13 -> clock_admit -> irq_load / clock_status`; matching read/stop logic in [net_tcp6_retransmit_clock.hepta](https://github.com/TrillionniumFoundation/HeptaKernel/blob/e0e75b5f9fc88ea1f99288e4540a3e98a42180bd/src/net_tcp6_retransmit_clock.hepta) | Privileged u64 API returns successful completed-epoch counts or explicit busy/invalid values. | Successful integers are epochs, not nanoseconds. The clock must not be reinterpreted as a wall clock. |
| [disk_init_timer_start.hepta](https://github.com/TrillionniumFoundation/HeptaKernel/blob/e0e75b5f9fc88ea1f99288e4540a3e98a42180bd/src/disk_init_timer_start.hepta) and [disk_init_timer_irq.hepta](https://github.com/TrillionniumFoundation/HeptaKernel/blob/e0e75b5f9fc88ea1f99288e4540a3e98a42180bd/src/disk_init_timer_irq.hepta) | Mode-zero PIT divisor11932; 256-byte state; full-width ticks and arms. IRQ success increments both after service/rearm. | This is an interrupt counter without an admitted nanosecond readout. Its [ABI](https://github.com/TrillionniumFoundation/HeptaKernel/blob/e0e75b5f9fc88ea1f99288e4540a3e98a42180bd/compatibility/disk-init-timer-abi.json) explicitly excludes timekeeping accuracy. |
| [x86_apic_one_shot_timer.hepta](https://github.com/TrillionniumFoundation/HeptaKernel/blob/e0e75b5f9fc88ea1f99288e4540a3e98a42180bd/src/x86_apic_one_shot_timer.hepta) and [x86_apic_periodic_timer.hepta](https://github.com/TrillionniumFoundation/HeptaKernel/blob/e0e75b5f9fc88ea1f99288e4540a3e98a42180bd/src/x86_apic_periodic_timer.hepta) | Selected f0 programming blocks use divider3 and initial count1048576; LVT mode differs. | No calibrated time conversion was found in these programming blocks. |
| [x86_linux_syscall_request.hepta](https://github.com/TrillionniumFoundation/HeptaKernel/blob/e0e75b5f9fc88ea1f99288e4540a3e98a42180bd/src/x86_linux_syscall_request.hepta), [x86_vfs_syscall_frame.hepta](https://github.com/TrillionniumFoundation/HeptaKernel/blob/e0e75b5f9fc88ea1f99288e4540a3e98a42180bd/src/x86_vfs_syscall_frame.hepta) | Request copy/sign extension; frame capture or supplied-RAX writeout. | Neither computes a time value. |
| [x86_native_syscall_dispatch.hepta](https://github.com/TrillionniumFoundation/HeptaKernel/blob/e0e75b5f9fc88ea1f99288e4540a3e98a42180bd/src/x86_native_syscall_dispatch.hepta), [x86_vfs_scalar_syscalls.hepta](https://github.com/TrillionniumFoundation/HeptaKernel/blob/e0e75b5f9fc88ea1f99288e4540a3e98a42180bd/src/x86_vfs_scalar_syscalls.hepta) | The former delegates a backend primitive. The latter's entry selects number8 seek and number72 F_GETFD. | No clock_gettime/gettimeofday/getitimer conversion was identified here. The primitive's backend implementation was not audited. |

The targeted search for clock_gettime, gettimeofday, getitimer, timespec, timeval, nanosecond/nsec, microsecond/usec, decimal ns/us scales, and the two new export names returned no matches in the 11 inspected old source files. This is limited textual evidence, not a global absence proof. The syscall inventory tests' NOT_IMPLEMENTED status is a conservative inventory default; it does not inspect implementation and is not used to establish absence.

## Why the current TCP computation must remain unchanged

The independent [TCP oracle](https://github.com/TrillionniumFoundation/HeptaKernel/blob/e0e75b5f9fc88ea1f99288e4540a3e98a42180bd/tests/net_tcp6_retransmit_support.py) defines:

```text
epochs(seconds) = 1 + ceil(seconds * 1193182 / 58976)
```

The admitted seconds values 1,2,4,8,16,32,60 correspond to 22,42,82,163,325,649,1215 epochs. The leading one discards credit for the first partly elapsed hardware window. The existing HIA table implements these admitted cases; no error was found. Its private fallback returns1215 for all remaining inputs, while the actual caller admits only the listed RTOs.

The deadline path first rejects invalid/busy epochs and clock rollback, then computes now-minus-armed. It requires armed <= previous <= now < 18446744073709551600. Its pure model deliberately includes near-UINT64_MAX epochs, so replacing that domain with the finite hardware quota would change the established contract. The [campaign source](https://github.com/TrillionniumFoundation/HeptaKernel/blob/e0e75b5f9fc88ea1f99288e4540a3e98a42180bd/tests/test_net_tcp6_retransmit.py) checks delay-minus-one versus exact delay, rollback/sentinel refusal, large epochs, complete owner/output/timer preservation, and a specific first-window-credit mutation. These are source observations; the campaign was not run.

The timer reserves bytes120..159 as zero. The output buffer's unchanged bytes are checked by the existing whole-buffer oracle. Neither can be borrowed as a timespec scratch area without a new interface and preservation proof. The private helper uses program.v8 and effects(); the new time-pair export uses link-views.v1 and effects(write,trap). This is also a profile/binding change, not an interchangeable function call.

## Exact network PIT domain

The [clock source](https://github.com/TrillionniumFoundation/HeptaKernel/blob/e0e75b5f9fc88ea1f99288e4540a3e98a42180bd/src/net_e1000_pit_clock.hepta) admits quota in 1..512. For active phase2, clock_admit requires epoch < quota. f13 additionally checks ownership, masks, status and pending state. Its successful result is the epoch; busy is18446744073709551600 and invalid is18446744073709551615.

The quota-th IRQ publishes phase3 and epoch=quota. A later f13 returns invalid. f14 returns stop status1 or0; it does not return the terminal epoch. Consequently **511 is the maximum successful f13 count** under quota512; the stopped state's count512 is not a successful sample. The [sample oracle](https://github.com/TrillionniumFoundation/HeptaKernel/blob/e0e75b5f9fc88ea1f99288e4540a3e98a42180bd/tests/test_net_pit_clock.py) independently distinguishes stopped, pending and active observations and checks only allowed sampling side effects.

The two clock sources share eight of the ten compared complete functions byte-for-byte. In f10 and clock_interrupt, the only difference is one call target, clock_arm to clock_retry_arm. The retry variant's bounded rearm helper does not change the successful epoch type or f13 admission.

The [project clock contract](https://github.com/TrillionniumFoundation/HeptaKernel/blob/e0e75b5f9fc88ea1f99288e4540a3e98a42180bd/docs/net-pit-clock-native.md) states that between two successful reads whose epoch difference is d, the following cycles may be credited as a conservative lower bound on elapsed cycles:

```text
credited_windows = max(0, d - 1)
credited_cycles  = credited_windows * 58976
```

The bound intentionally omits time spent servicing interrupts or stalled with OUT high. There is no finite upper bound on omitted delay. The number is an elapsed lower bound under the pinned clock profile, not an exact time sample. The 32s and60s RTO thresholds exceed the clock's finite512-record lifetime, and this audit does not close that liveness limit.

## Selected next source task: a real bounded arithmetic bridge

**Proposed path, not created:** `src/net_pit_elapsed_timespec64.hepta.in`.

Proposed export:

```text
native_pit_epoch_elapsed_timespec64(
    output:mutbuf, first:u64, last:u64, quota:u64
) -> u32 effects(write,trap)
```

The complete intended computation is:

1. If output length is below16, return2 without modifying any byte.
2. Require 1 <= quota <= 512 and first <= last < quota. Otherwise return1 without modifying any byte.
3. Compute d=last-first. Use zero credited windows for d=0 or d=1; for d>=2 use d-1. Subtract only on the admitted branch.
4. Compute the following exact unsigned integer expression, with flooring division:
   `lower_ns = (credited_windows * 58976 * 1000000000) / 1193182`.
5. Call [native_linux_ns_to_timespec64](https://github.com/TrillionniumFoundation/HeptaKernel/blob/e0e75b5f9fc88ea1f99288e4540a3e98a42180bd/src/linux_ns_time_pair.hepta.in) exactly once with output and lower_ns. Preserve its status and its unchanged-capacity-tail behavior.

The dependency is the complete e43b9d61a39a7d3c27772270493eeedefb920d49 source, 3,657 bytes, SHA256 eb91b4f5d5ef343374dd9590594927fb813124eb9b70ca74f78c29310af16969. The existing export interprets its u64 as signed-nanosecond bits, writes little-endian signed seconds plus normalized nanoseconds into16 bytes, and returns0; short views return2 without writes. This proposal only supplies nonnegative values far below INT64_MAX. It needs no duplication or modification of the existing time-pair library.

### Constants and arithmetic bounds

| Value | Exact source / reasoning |
| --- | --- |
| quota<=512 and active epoch<quota | clock_admit / f10 in the fixed clock sources |
| minimum credited window58976 | clock_arm admits latched remaining count58976..60000; the clock contract explains the discarded first window |
| PIT frequency1193182 | Fixed tests/net_tcp6_retransmit_support.py PIT_HZ and the project clock contract's pinned QEMU profile. This audit does not independently requalify arbitrary hardware frequency. |
| nanoseconds per second1000000000 | Existing e43b time-pair source; exact decimal integer |
| d<=511 and credited_windows<=510 | Two admitted active reads under quota512 |
| credited_cycles<=30077760 | 510*58976 |
| multiplication numerator<=30077760000000000 | 510*58976*1000000000; strictly below2^55 and therefore below UINT64_MAX |
| lower_ns<=25208023587 | Exact integer division by1193182; maximum pair is sec25,nsec208023587 |

Every arithmetic step fits u64 on the admitted domain. BigInt was used for the audit's constants and rational-floor observations; large decimal values were not converted through floating point. These numerical observations do not execute HIA or qualify a future implementation.

### Conditions before a real caller can use it

The tuple's numeric bounds cannot authenticate clock ownership or provenance. A future caller must establish that both values came from successful f13 reads of the same uninterrupted clock instance/generation and quota. It must not supply the busy/invalid values, a stop status, or the stopped terminal count. It must preserve the existing IF/ownership and sampling requirements without adding device access to this arithmetic helper.

An actual caller must provide an owned checked output view, retain clock error handling, bind the link-views export, and define whether it wants an elapsed lower bound at all. No current caller was modified. A future clock_gettime/gettimeofday implementation still needs a coherent nanosecond provider, clock origin/type policy, user-copy and error rules. getitimer additionally needs process interval-timer state and semantics. This helper supplies none of those missing services.

The bounded follow-up can be implemented and checked using source parsing plus exact integer/byte models: full delta domain0..511, quota endpoints, ordered pairs and rollback, sentinel values, short views, and capacity tails. The comparator must verify all output allocation bytes. No native controller or restarted old task is required.

## Evidence limits

This package is a read-only audit and an unimplemented proposal. It records no source bug, no caller adoption and no runtime pass. Original evidence and the stopped ordinary32 owner/loading/guest path remain untouched. All previous compilation, object, C-unit or runtime evidence belongs to its original receipt; none was repeated for this audit.
