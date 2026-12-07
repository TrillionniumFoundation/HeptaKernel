# Phase-masked native HIA e1000 INTx

The original single-flight IRQ owner rejected a real Linux TCP schedule when
another RX arrived after the TX ICR read. Its PCI deassert guard saw that new
cause, returned zero and trapped. That original failure remains retained in
`validation/linux-tcp-peer-20261207/`; the old profile is unchanged.

`src/net_e1000_irq_coalesced.hepta` and
`src/net_e1000_irq_coalesced_worker.hepta` add a separately qualified path.
HIA owns mask changes, cause acknowledgement, descriptor checks, PIC EOI,
ownership publication, receive release and continuation. The raw native RF
entry and TCP/stateless protocol bodies remain unchanged. No new assembly
driver or host packet pacing supplies this behavior.

## Ordering and ownership

Only RXT0 is enabled while waiting for RX; only TXDW is enabled while waiting
for an outstanding TX. The callback verifies that exact mask, disables both
sources through IMC, reads back IMS=0, and then reads ICR. The relevant bit
must be present, but an ICR containing both RX and TX is valid. The original
native descriptor completion must still succeed before any completion is
published. PCI deassert and specific slave/master PIC EOI remain checked.

Both worker entries require IMS=0 before changing descriptor ownership. A
reply publishes phase 2 before enabling TXDW. A completed reply or a dropped
packet releases the current RX, advances the bounded counters and publishes
phase 0. It then checks the next descriptor once. An actual completed next
descriptor requests RXT0 through ICS before RX is enabled again. This request
is a notification: the subsequent IRQ independently rechecks the descriptor
before publishing RX completion. The worker never publishes RX completion.
At the finite frame target, it leaves IMS=0 and does not rearm.

The single descriptor check closes the read-to-clear notification gap. A new
packet before ICR may lose its cause when TX acknowledges both bits, while its
DD remains. A packet after ICR either has DD at the check or leaves a cause
latched while RX is masked. Enabling RX makes that retained cause deliverable.
RDT is written before checking the next slot, including packets the device
releases from its input queue when that write makes space.

These are the pinned QEMU e1000 model's documented register operations:
[ICR, IMC, IMS, ICS and RDT implementation](https://github.com/qemu/qemu/blob/v10.0.13/hw/net/e1000.c).
The source SHA-256 is
`64322d7410e9689bfcfdda6c2cf7b745e4ae8c0403635b6d08f40517ff406853`.
The model retains a minimum interrupt moderation delay even when the guest
requests zero; the tests do not require immediate delivery after enabling IMS.

## Actual Linux counterpart

`test-net-irq-coalesced-linux` executes the unchanged Linux 7.3.4 TCP `/init`
counterpart and the new HIA driver in separate PC and Q35 VM pairs. The relay
forwards original bytes immediately. It does not synthesize packets or pace
Linux to match target completion. It requires both VM exits, all five binary
echo rounds (1, 7, 64, 511 and 512 bytes), a positive-length EOF request, every
complete TCP owner record, exact wire replies, original IRQ records, device
completion bits, PIC state and preserved GPR/RSP returns.

The existing RF observation contract is retained: QEMU's interrupt trace is
the pre-entry snapshot, whereas the delivered frame may additionally contain
RF. All other flag bits agree and HIA retains the delivered frame. This work
does not change the raw entry's accepted flags or claim physical-hardware RF
qualification.

The exact existing network bzImage and configuration are reused from
`validation/linux-tcp-peer-20261207/network-build.tar.xz`. Their complete hashes
are checked before execution; this is not a fresh Linux build. The HIA objects
are freshly compiled twice with an empty PATH. Their complete native text is
bound to both the linked ELF and the Multiboot image.

```sh
make test-net-irq-coalesced-linux \
  HEPTA_COMPILER=/absolute/core-compiler/native-compiler \
  HEPTA_KERNEL_RF_COMPILER_DIR=/absolute/kernel-rf-compiler \
  LINUX_REFERENCE_NET_BUILD=/absolute/network-build \
  QEMU=/absolute/qemu-launcher \
  QEMU_BINARY=/absolute/qemu-system-x86_64 \
  NET_IRQ_COALESCED_LINUX_OUTPUT=/absolute/new-output
```

## Directed real-device bursts and causal controls

The final separate burst campaign passes all sixteen PC/Q35 executions and
observes 262 actual hardware IRQs. The host sends original Ethernet frames;
QMP only observes registers, DMA and CPU state. Explicit test-only COM1 gates
hold the guest at selected windows until those real descriptors have completed.
The assembly gate preserves flags/registers and does not publish descriptor
ownership, phase, completion or EOI. Production waiting still uses HLT and the
native IRQ owner. The largest deliberately queued burst is seven packets.

Each row below runs on both boards:

| Case | Observed result per board | Required evidence |
| --- | --- | --- |
| Reply-first burst | 35 RX, 28 TX, 63 IRQ | Actual TX ICR contains both RX and TX, exact wire/owner records and ring wrap |
| Drop-first burst | 35 RX, 24 TX, 59 IRQ | Completed next descriptors continue through native ICS/IMS rearm |
| Quiet gap | 2 RX, 0 TX, 2 IRQ | Two observations prove HLT and empty next DD before the next real frame |
| Skipped ICR clear | 2 IRQ, only 1 RX publication | Stale cause with empty next descriptor reaches exact native refusal |
| Missing ICS rearm | 1 IRQ, 1 RX publication | Completed next DD remains at HLT with IMS128 and no RXT0; explicit diagnostic NMI |
| Wrong phase mask | 2 IRQ, only 1 RX publication | Actual IMS129 in phase2 refuses before TX completion publication |
| False RX cause | 1 IRQ, no completion | ICS alone, without RX DD, refuses before protocol initialization |
| Worker with IMS enabled | 1 RX publication, no TX submission | f8 refuses before mutation; RX remains owned and TDT/TDH stay zero |

The three IRQ refusal controls must end at the exact raw RF profile's
`post-frame-null` guard with vector6, error0, CPL0 and RAX0, and retain the
matching original IRQ frame. The worker control must hit `worker_fault` with
RAX0 and leave the TX descriptor at its initial DD value. The missing-rearm
control requires two independent live observations before an explicit NMI;
a timeout or arbitrary exception never counts as detection.

The natural Linux runs each pass 15 RX, 13 TX, 28 IRQ records and 1,095 echoed
bytes. They do not themselves contain a combined cause. The reply-burst runs
each contain exactly one actual TX IRQ with `ICR=0x81`, with a preceding
phase2/IMS1/next-DD observation. These are separate evidence claims.

```sh
make test-net-irq-coalesced-burst \
  HEPTA_COMPILER=/absolute/core-compiler/native-compiler \
  HEPTA_KERNEL_RF_COMPILER_DIR=/absolute/kernel-rf-compiler \
  QEMU=/absolute/qemu-launcher \
  QEMU_BINARY=/absolute/qemu-system-x86_64 \
  NET_IRQ_COALESCED_BURST_OUTPUT=/absolute/new-output
```

The complete final and development originals are retained under
`validation/native-coalesced-intx-20261207/`. Development observer failures
are preserved without passing credit; final reports bind the exact source,
native text, images, emulator, traces, wire bytes and owner records.

## Boundaries

The contract remains a single BSP with interrupts disabled in the worker,
exclusive ownership of one fixed e1000 and its mapped state/DMA, sixteen RX
and TX slots, at most one outstanding TX, and at most 255 processed inputs
per fixture. Queue overflow, arbitrary malformed hardware descriptors, shared
IRQs, MSI/MSI-X, SMP, physical devices, general scheduling and Hepta socket
syscalls remain outside this component. The finite Linux peer and directed
bursts do not qualify every arrival ordering, arbitrary queue pressure or
unbounded liveness. All full Linux acceptance gates remain HOLD.
