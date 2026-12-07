# Conservative PIT0 epochs beside the e1000 interrupt

The 26-function HIA module now compiles reproducibly with the locked RF-aware
compiler: two empty-PATH builds produce the same 43,944-byte ELF with no
unresolved symbols. The final device campaign passes 14 actual PC/Q35 runs with
the locked QEMU executable and 82 frozen inputs checked again after execution.
The module introduces a closed IRQ multiplexer and coarse hardware-window
counter as the next dependency for TCP timeout recovery. It does not implement
retransmission. The complete original observations and earlier failures are
retained under `validation/native-net-pit-clock-20261207/`.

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

To see why the subtraction is required, suppose the first successful read is
epoch k while the next one-shot window is already running. A later successful
read of k+d means d additional windows have completed. The first of those
windows may have almost finished before the first read, so it contributes no
guaranteed time between the reads. Each of the remaining d-1 windows starts
after the first read and completes before the second. Each accepted rearm has
at least 58,976 cycles remaining. Dropped service time can delay a future
timeout, but cannot make this lower bound expire it early. For example, at the
locked PIT frequency a one-second minimum needs at least 22 additional epochs:
21 * 58,976 exceeds 1,193,182 cycles, whereas 20 * 58,976 does not.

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
The final campaign compares both interrupt sources with QEMU CPU events,
retains the old EOI/ICR/IMS controls and rejects two compiled clock-reader
defects. Each positive board completes 249 RX frames, 187 exact wire replies,
436 NIC IRQs and 24 PIT IRQs. All 250 guarded TCP owner records and 627 clock
samples match. The 460 hardware interrupts correspond to 455 completed waits
on PC and 454 on Q35: five and six additional interrupts, respectively, return
to an already interrupted wait. These are measured schedule differences, not
assumptions about fixed interrupt timing. Full Linux acceptance remains HOLD.

## TX observation and future deadline binding

The independent device observer invokes the same f13 reader after the native
worker's successful f8 submission and after the native TX IRQ publishes its
completion. The first point follows the descriptor/TDT publication; the second
follows the driver's completion acknowledgement and precedes f9 releasing the
RX descriptor. A successful timestamp taken after publication is deliberately
later than the publication itself. Its elapsed lower bound therefore also
cannot expire a transmission early. These are observations, not an implemented
TCP timer or an assertion that every sample succeeds.

A `-EBUSY` observation supplies no timestamp. A future timer owner must retain
the exact outstanding TCP sequence interval while allowing the pending IRQ to
run, then obtain a successful sample and revalidate that interval before
arming a deadline. It must not convert `-EBUSY` to zero, use an earlier epoch
as a fresh publication stamp, or arm an interval that an intervening ACK has
already retired. Clock exhaustion or `UINT64_MAX` also supplies no timestamp.

The two interrupt sources may both return to one sleeping worker before its
CLI continuation executes. IRQ events and completed waits are separate
counts. The observer numbers each wait in r10 before SAVE_GPRS. It also emits
all pre-STI GPRs, RSP and RFLAGS; every QEMU IRQ event must
match that independent observation. Consecutive events with the same number
must retain the same full CPU image, and exactly one final GPR comparison is
required for each completed wait. The unchanged network oracle receives an
explicit derived view for its original single-source count convention; full
raw IRQ events, actual wake counters and all wait snapshots remain separate
and are checked before that view is constructed.

## Exact controls and retained scope

The wrong network EOI and skipped ICR-clear controls reach the original native
post-dispatch-null guard with the expected PIC/PCI/ICR state. Masked IMS proves
external RX DD/EOP, no network publication and an actually halted worker before
a QMP-injected diagnostic NMI; QEMU is paused and HLT rechecked to exclude a
timer wakeup race. The wrong PIT EOI control reaches the same exact native
guard with master ISR0 still set and zero published epochs. None of these
controls accepts a generic crash or timeout.

Both reader defects must complete all 249 network inputs and exit normally.
Ignoring OUT and IRR0 rejects the independent clock oracle at five PC samples
and four Q35 samples. Returning epoch+1 rejects 619 samples on each board.
The original pending probe waits for real OUT high, then uses two independent
PIT2 windows exceeding a full 16-bit counter cycle while IF remains clear.
Two consecutive reads must still refuse pending IRQ0 and leave epoch zero.
Raw count wrap is therefore never promoted into elapsed time.

This qualification retains the existing one-frame-at-a-time external peer and
one bounded TCP connection. It does not qualify natural Linux TCP RX/TX
coalescing, general IRQ scheduling, retransmission, RTT estimation, congestion
control or a guest socket ABI. The separate actual Linux peer's PC INTx
concurrent-arrival failure is not repaired by this clock module.

Reproduction after including `tools/net_pit_clock.mk` in the main Makefile:

```sh
make test-net-pit-clock \
  QEMU=/absolute/qemu-launcher \
  QEMU_BINARY=/absolute/qemu-system-x86_64 \
  HEPTA_COMPILER=/absolute/locked-core-compiler \
  HEPTA_KERNEL_RF_COMPILER_DIR=/absolute/locked-rf-compiler-directory \
  NET_PIT_CLOCK_OUTPUT=/absolute/new-output-directory
```

The final raw archive contains 395 regular files, including every input,
compiled subject/control and linked image, both actual machine traces, wire
streams, owner/clock/wait observations, original report and source candidate
patch. Its QEMU launcher hash is recorded separately from the unchanged
qualified QEMU ELF. Earlier archives retain the initial missing call effect,
the incorrect one-IRQ-per-wait test assumption, and a malformed unexecuted
reader control; those attempts are not included in the final 14-run count.

## Independent main integration

The main integration independently reviewed every new native function, the
epoch lower bound and all complete-frame/clock controls, then executed a new
fourteen-run Make campaign. All 82 original source inputs and 83 total main
inputs match. The fresh positive PC/Q35 runs observe 24/26 clock IRQs and
454/455 completed waits, respectively, while each retains 436 NIC IRQs, 249 RX
frames, 187 exact wire replies, 250 owner records and 627 correct clock reads.
The pending-reader controls reject six samples each; next-epoch controls reject
620/622. These schedule-dependent observations are retained separately from
the original qualification, with 395 manifested original files plus manifest.
See `main-integration.json`, `main-execution.json`, `main-independent-review.json`
and `main-originals.tar.xz` in the validation directory. Neither repeat nor
review promotes a whole Linux gate or counts as a remote CI execution.
