# Bounded native e1000 service with concurrent RX and TX causes

This source checkpoint has passed two identical empty-PATH compilations of each
new HIA module with the locked RF compiler. It has no device qualification yet.
The fixed Linux peer's original PC failure remains a blocker until the new
profile completes that same unpaced client and the new precise controls.
The original `net_e1000_irq_queue.hepta`, `net_e1000_irq_worker.hepta`, TCP
endpoint, Linux client and PIT qualification remain unchanged.

## Concrete boundary and ownership

The original phase-2 handler reads TXDW, then a new RX event keeps PCI INTx
asserted. Returning zero at the existing deassert guard is correct for its
one-frame-at-a-time scope. This new profile masks the device while collecting
causes and requires actual PCI deassertion before PIC EOI. It separates the
number of hardware IRQ records from RX/TX descriptor completions.

The scope remains one BSP, IF clear in native worker calls, an exclusively
owned e1000 at 00:03.0, fixed MMIO/DMA reservations, 16 descriptors per ring,
one passive TCP owner and at most 255 processed Ethernet inputs per session.
Each native service call examines at most one RX descriptor twice or one TX
descriptor once. Cause clearing is bounded by 32 ICR reads. There is no
unbounded readiness loop or assembly descriptor policy.

The IRQ callback requires the exact master/slave PIC ISR ownership. It saves
the current IMS, writes IMC for RX/TX, verifies IMS zero, collects ICR causes
and checks the pinned model's non-clearing ICS view. It rejects RXO and a
cause which does not belong to the previously enabled mask. It requires PCI
interrupt status zero, sends both specific EOIs, verifies both PIC ISRs zero,
and only then records the IRQ and publishes retained causes. A later arrival
while IMS is zero remains masked and cannot invalidate the deassert check.

The worker consumes the retained RX notification by checking the current
owned descriptor. A ready descriptor publishes RX_READY. The RX release
primitive still clears only that descriptor and advances RDT exactly once;
it never releases the descriptor currently used by the protocol or an
uncompleted TX. After release, the worker may service the next completed RX
slot under the same retained notification.

When the ring appears empty, the worker clears pending causes while masked,
then checks the current RX descriptor again before unmasking RX/TX. Arrival
before that second check is discovered by DD; arrival after it leaves a
pending cause which asserts INTx when IMS is re-enabled. Clearing a cause
after the final descriptor check would lose this guarantee and is forbidden.

TX submission retains the owned RX descriptor, publishes phase 2, then enables
TXDW alone without clearing its newly generated cause. RX stays masked while
TX is outstanding. The next real device IRQ must capture TXDW before the
worker can observe DD and publish TX_DONE. Thus this version does not replace
TX IRQ completion with a busy poll or a synthetic interrupt. The same IRQ may
also retain new RX causes for the next receive service.

## ABI and retained evidence

The GS state remains at 0x500000 with a 256-byte header and 512 native IRQ
records of 128 bytes. Existing offsets retain their meaning except that the
hardware IRQ count is no longer constrained to RX+TX completion counts.

| Byte offset | Owned value |
| --- | --- |
| 48 | Phase: 0 idle, 1 RX_READY, 2 TX pending, 3 TX_DONE |
| 64 | Published hardware IRQ records only |
| 72 / 80 | Published RX / TX descriptor completions |
| 88 | Released RX descriptors |
| 128 | Bounded input quota, 1..255 |
| 136 / 144 | Replies / inputs consumed without a reply |
| 232 | Tracked current IMS: 0, TX-only 1, or RX/TX 129 |
| 240 | Retained RX/TX work causes: 0, 1, 128, or 129 subject to phase invariants |
| 248 | Reads in the latest bounded ICR-drain operation, 0..32 |

Each IRQ record retains the actual accumulated cause, pre-service phase,
RX/TX cursors, PIC ISR before/after, PCI status, number of drain reads, device
head/tail values, current descriptor state and native RIP/RFLAGS. Independent
test observers must retain every native worker operation and its before/after
state; worker progress is never counted as another hardware IRQ.

| Export | Contract |
| --- | --- |
| IRQ f7(state, quota) | Existing cold setup plus the new tracked-mask field |
| IRQ f6(frame) | Mask, clear/retain causes, verify deassert/EOI and publish one IRQ |
| Worker f10(state) | Return 0 WAIT, 1 RX_READY, 3 TX_DONE, or UINT64_MAX refusal |
| Worker f8(state, length) | Existing drop/submit ABI; successful TX enables TXDW alone |
| Worker f9(state) | Existing completed-TX release ABI |

The test worker calls f10 and executes STI/HLT only on WAIT. The protocol sees
RX_READY only after native descriptor admission; the existing f8/f9 calls own
submission and release. Test assembly records bytes and transports these
explicit results. It constructs no packet or completion.

## Ring exhaustion and qualification still required

The locked QEMU model stops accepting into a full RX ring and flushes queued
backend packets when RDT supplies capacity. The socket backend's buffering is
part of the emulator, not a host pacing policy. This behavior must be exercised
with actual full-ring DMA observations and bounded bursts; it is not a claim
about unbounded traffic or physical NIC loss recovery. If the device reports
RXO, this profile refuses with the cause retained and IMS masked, without
publishing a fabricated completion. It does not recover lost packets.

The next gate must run the unchanged real Linux socket client on PC and Q35,
retain original wire streams and Linux syscall returns, compare each TCP
owner observation, and independently check hardware IRQ records against CPU
events. Separate controls must distinguish skipped masking, skipped ICR clear,
wrong EOI, failed re-enable, the empty-check/re-enable arrival race, and
descriptor ownership errors. A generic timeout or crash cannot pass a control.

Primary model source is QEMU v10.0.13, commit
`98f88efe8f07067667b8d9b1a5ce9551d34036c1`, obtained through a depth-one partial
Git checkout. The model source is a reference only; no QEMU or Linux C object
joins the HIA target. Full Linux acceptance remains HOLD, with no RTO,
retransmission, congestion control, multiple connection or guest socket ABI
claim.
