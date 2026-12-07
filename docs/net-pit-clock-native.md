# Conservative PIT0 epochs beside the e1000 interrupt

The 26-function HIA module now compiles reproducibly with the locked RF-aware
compiler: two empty-PATH builds produce the same 43,944-byte ELF with no
unresolved symbols. Device qualification is still pending. The module introduces
a closed IRQ multiplexer and coarse hardware-window counter as the next
dependency for TCP timeout recovery. It does not implement retransmission.

The unchanged e1000 callback and setup bodies remain in the new module. A new
common entry reads the real master/slave PIC ISR. Master IRQ0 with no slave ISR
routes to the PIT owner; all other cases enter the original e1000 admission and
ICR/EOI path. The existing RF-preserving native IRQ entry remains the direct IDT
target, and no assembly protocol/IRQ-source policy is introduced.

## Epoch contract

One epoch means one observed completed PIT0 mode-zero window. Programming writes
60,000 cycles and requires OUT low, the configured mode, and a latched remaining
count within 58,976..60,000. The IRQ0 handler requires actual ISR ownership,
OUT high, no second pending IRQ0, and specific EOI clearing before publication.
It rearms only after service, so there is no periodic autoreload to silently
combine multiple periods into one observed interrupt.

The read API returns only the completed epoch number. It refuses an expired OUT
or pending PIC IRR0 with `-EBUSY`; the caller must allow pending IRQ0 service and
retry. Invalid ownership, phase, mode, mask or execution context returns
`UINT64_MAX`. The counter never wraps: bounded capacity exhaustion stops and
masks the clock. State, sample counters and record bounds are admitted before
access or publication. All calls require IF clear and sole BSP ownership.

The integer is **not exact elapsed time**. Between two successful reads with
epoch difference d, only `max(0, d - 1) * 58976` cycles may be credited as a
conservative lower bound. The subtracted first window may already be partly
elapsed when the first read occurs. IRQ service gaps and time spent with OUT
high are deliberately omitted. There is no finite upper bound on this omitted
delay if interrupts are held disabled or the executor is paused. A future
deadline policy must use this same contract at publication/completion and at
expiry; comparing d directly with a nominal period would permit early expiry.

The locked QEMU model defines PIT frequency 1,193,182 cycles per second and
mode-zero OUT becomes high only when the programmed count is reached. Its
count read itself wraps at 16 bits after expiry, which is why the read contract
uses OUT/IRR and completed epochs rather than treating a wrapped count as elapsed
time. These claims apply to the pinned emulated profile, not arbitrary hardware.

Primary sources at QEMU v10.0.13:

- [i8254.h](https://github.com/qemu/qemu/blob/v10.0.13/include/hw/timer/i8254.h)
- [i8254.c](https://github.com/qemu/qemu/blob/v10.0.13/hw/timer/i8254.c)
- [i8254_common.c](https://github.com/qemu/qemu/blob/v10.0.13/hw/timer/i8254_common.c)

## Interface and reservation

| Export | Role |
| --- | --- |
| f10(state, quota) | Require both PICs masked and a zero owned header; program and publish a prepared clock |
| f7(state, frames) | Original unchanged NIC/PIC setup; called between preparation and enable, resetting stale PIC requests |
| f11(state) | Require active-low OUT, no pending IRQ0 and the original PIC mask; unmask only IRQ0 in addition to the NIC cascade |
| f12(frame) | Dispatch the two actual interrupt sources through native HIA |
| f13(state) | Read the admitted coarse epoch or refuse a pending/invalid observation |
| f14(state) | Stop publication and mask IRQ0 while preserving the network cascade |

The new clock owns 0x520000..0x53c07f: a 128-byte header and up to 512 records
of 224 bytes. This is disjoint from the NIC's GS reservation, DMA, TCP's
640-byte record and the captured stack. Each clock record retains the full
160-byte native IRQ frame plus epoch, ISR/EOI, OUT/rearm and sample-count data.
The actual linked fixture must prove the remaining stack/owner layout.

Initialization while a previous clock is active is rejected. The exclusive
test profile does not save an arbitrary pre-existing PIT0 configuration.
Ordinary network frames retain the existing 255-frame/512-network-IRQ limits.
The first device campaign will compare both interrupt sources with QEMU CPU
events, retain the old EOI/ICR/IMS controls and require independent clock-read
and pending-IRQ controls. Until that evidence exists, full Linux acceptance
and this clock's device qualification remain HOLD.
