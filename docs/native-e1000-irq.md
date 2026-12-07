# Native HIA e1000 legacy INTx

This profile connects the actual e1000 interrupt to the RF-preserving native
HIA entry. RX and TX completion are observed inside the native IRQ callback.
A native worker submits or releases descriptors after IRQ state publication;
the surrounding transport sleeps with STI/HLT/CLI while waiting. There is no
runtime RX/TX completion polling fallback.

The bounded contract is one BSP, exclusive e1000 PCI 00:03.0, BAR0 0xf0000000,
DMA 0x400000..0x413fff, separate 16-entry RX/TX rings, and one external frame in
flight. Setup reads the actual PCI interrupt line/pin, accepts INTA on a slave
PIC line, configures level delivery, and unmasks only that line and the master
cascade. Qualification observes IRQ11/vector 0x2b on both PC and Q35.

Full Linux acceptance remains **HOLD**. This does not qualify arbitrary PCI
topology, shared INTx, concurrent RX bursts, NAPI, MSI/MSI-X, SMP, user mode
entry, physical hardware, general sockets, or real network timing. Bootstrap,
the sleeping worker/protocol ABI transport and final diagnostic observers
remain assembly and are not counted as HIA.

## Native code and ownership

The unchanged `src/x86_native_kernel_rf_irq.hepta` is the direct IDT target.
It captures all 15 GPRs and the five hardware frame words, calls the HIA
callback selected by GS_BASE, validates the returned frame and performs native
IRETQ. There is no assembly device IRQ wrapper or assembly IRET path.

The initial combined development source and a queue-plus-helper variant were
rejected. That observation did not establish a function-count limit: the same
locked compiler accepts independent 17- and 32-function controls, and its
existing capacity qualification covers 192 functions. The exact original
source-shape refusal remains unexplained. The implemented decomposition uses
independently compiled, closed HIA modules:

| Module | Exports | Responsibility |
| --- | --- | --- |
| Existing `net_e1000_split_queue.hepta` | f0..f5 | Initial queue setup and independent preflight controls |
| `net_e1000_irq_queue.hepta` | f6, f7 | IRQ completion, ICR clear, PIC acknowledgement, state/log publication, IRQ setup |
| `net_e1000_irq_worker.hepta` | f8, f9 | Submit a reply or release a drop; release RX after IRQ-observed TX completion |
| Existing Ethernet endpoint | f0 | ARP, UDP, ICMPv4, ICMPv6, Neighbor Discovery and UDP6 |

The IRQ module has 16 functions and the worker module 15. The harness's
16-function check is a conservative budget for these chosen modules, not the
compiler's general capacity; its legacy failure-message wording is not a
capacity claim. Required original
queue function bodies are retained unchanged. The harness compares those
bodies byte for byte, checks the three shared state helpers for identity,
compiles every module twice with an empty PATH, and binds every entire native
text section into the ELF and Multiboot image. There are no unresolved
foreign imports.

The original queue's f1 and f4 completion observers are called once from the
hardware callback. Native submission/release retain the original f2/f5 bodies.
Release validates RX ownership; that validation does not wait by polling for
RX completion.

## IRQ state machine

GS_BASE must equal the separately mapped reservation at 0x500000. A 256-byte
header is followed by 512 records of 128 bytes: 65,792 bytes total. This
reservation is disjoint from DMA and the captured 160-byte stack frame.

Native admission requires IF=0, the exact state address, fixed MMIO/DMA
geometry, a valid slave IRQ, slots below 16, a phase below 4, fewer than 512
IRQs, and a target between 1 and 255 frames. It checks completed/reply/drop
counts, RX/TX completion relationships and indices derived from those counts.
Arithmetic is bounded before publication. The reservation and interrupted
stack must already be owned and mapped; these guards do not prove arbitrary
pointer or stack ownership.

| Phase | Meaning | Allowed transition |
| --- | --- | --- |
| 0 | Waiting for RX | Hardware RXT0 observes RX and publishes 1 |
| 1 | RX_READY, descriptor still owned | Native f8 releases a drop to 0, or submits a reply to 2 |
| 2 | TX submitted, RX still owned | Hardware TXDW observes TX completion and publishes 3 |
| 3 | TX_DONE, RX still owned | Native f9 releases RX, advances applicable indices and publishes 0 |

The callback requires the master ISR to contain only the cascade bit and the
slave ISR to contain exactly the configured line. It reads ICR once to clear
the cause, requires IMS=0x81 (RXT0/TXDW), and requires the enabled cause to match
the phase. A real descriptor completion is required before publication.

It then reads PCI command/status while preserving CF8. PCI status must show
INTx deasserted. It issues specific slave-line and master-IRQ2 EOIs, reads both
ISRs and requires both empty. Only then does it log the observation, increment
RX/TX and total counts and publish the next phase. Refusal returns zero and
reaches the raw entry's exact `post-frame-null` UD2 guard.

One-frame-in-flight prevents a second RX arrival while TX is pending.
Unexpected ownership/cause combinations are refused. This is not a shared IRQ
dispatcher.

## Recorded evidence

The header consists of 64-bit values:

| Byte offset | Values |
| --- | --- |
| 0..24 | Callback, IRQ line, MMIO base, DMA base |
| 32..56 | RX slot, TX slot, phase, RX length |
| 64..88 | Total IRQs, RX IRQs, TX IRQs, completed frames |
| 96..120 | Last ICR, IMS, combined PIC ISR before/after EOI |
| 128..152 | Target frames, replies, drops, PCI command/status after clear |
| 160..184 | RDH, RDT, TDH, TDT observed inside the last IRQ |
| 192..224 | Raw frame pointer, saved RIP, saved RFLAGS, RX/TX status-length words |
| 232..248 | Reserved; observer requires unchanged values |

Each native record contains actual ICR, old phase, RX/TX indices, PIC ISRs
before/after EOI, PCI status, completion result, four queue pointers, both
descriptor status/length words, saved RIP and RFLAGS. Unpublished records and
adjacent guards retain sentinels.

The independent final observer captures the CPU exception frame, PIC ISRs and
masks, PCI status, ICR/IMS, queue pointers, ELCR, CF8, the last wait's GPR
snapshot, raw IRQ frame, entire state/log reservation and all DMA bytes.
QEMU's CPU interrupt trace independently supplies vector, instruction, flags
and all GPRs. Every normal wake checks all 15 GPRs and RSP.

A CF8 selector canary is installed after native setup. Selecting that address
does not write PCI configuration. The final observer proves IRQ-time status
reads restore the canary.

The last native log's RDT is intentionally the pre-release value: the last TX
IRQ observes RX still owned. Native f9 advances RDT once before the final
independent capture. Each observation is checked against its own state,
rather than requiring these different moments to match.

## Causal controls

Every control sends a newly generated real packet after guest readiness.
No control accepts a host deadline as evidence.

| Control | Required consequence |
| --- | --- |
| Wrong master EOI | RX DMA completes; one device IRQ occurs; slave ISR clears but master IRQ2 remains; nothing is published; exact native guard refuses |
| Skipped ICR clear | Mutant reads non-clearing ICS; PCI INTx remains asserted and both PIC ISR bits remain; nothing is published; exact native guard refuses |
| Masked IMS | RX DMA has DD/EOP and the external bytes; no device IRQ or worker completion occurs; CPU is in HLT with phase/count zero; host explicitly injects NMI for diagnosis |

The skipped-clear mutant uses the pinned QEMU e1000 model's readable,
non-clearing ICS behavior only to inject the fault. Production reads ICR.
See [QEMU v10.0.13 e1000 model](https://github.com/qemu/qemu/blob/v10.0.13/hw/net/e1000.c)
and its [PCI INTx status implementation](https://github.com/qemu/qemu/blob/v10.0.13/hw/pci/pci.c).

For masked IMS, an anonymous inherited socketpair carries QMP. The host reads
RX DD/EOP, phase/count and IMS, and obtains CPU registers. Only after observing
completed DMA, HLT and zero publication does it inject NMI. The first named
AF_UNIX attempt was rejected by the executor and is retained as a failed
development run, not a passing negative control.

## Reproduction and limits

The complete campaign runs 61-frame and 241-frame mixed traffic on PC and Q35.
Every malformed frame is followed by a valid recovery frame. The larger run
wraps RX 15 times and TX 7 times, with different indices after drops. Replies
are checked byte for byte against independent protocol oracles.

The qualified campaign binds the endpoint/UDP6 sources from main
3247ff257cb585e85ccc15b17b7c0c0cb77e4059. Its 10 real runs pass with 604 positive
RX frames, 304 exact replies, 908 IRQ publications/returns and four additional
hardware IRQs deliberately refused by the EOI/ICR controls. The stream includes
38 actual UDP6 atomic replies, each preceded by an invalid fragment that is
refused, and 12 ordinary UDP6 replies. Both masked-IMS controls complete only
through the independently diagnosed NMI exit. All 56 direct/indirect project
source inputs are frozen and reread unchanged.

See the bounded receipt and raw originals in
[native-e1000-irq-20261206](../validation/native-e1000-irq-20261206/README.md).

After including `tools/net_e1000_irq.mk` at the top level:

```sh
make test-net-e1000-irq \
  HEPTA_KERNEL_RF_COMPILER_DIR=/path/to/qualified/kernel-rf \
  HEPTA_COMPILER=/path/to/locked/core/compiler \
  QEMU=/path/to/qemu-system-x86_64 \
  NET_E1000_IRQ_OUTPUT=build/net-e1000-irq-fresh
```

If QEMU names a launcher, set `QEMU_BINARY` to its actual ELF executable. The
harness binds launcher, emulator, Python and GNU build-tool identities before
and after execution, along with both compilers, every direct/indirect project
source import, raw objects, whole linked text, ELF and image. Use a fresh
output directory.

The checked-in validation receipt identifies the precise final protocol
baseline. Earlier development and pre-integration campaigns remain separate
and are not added to final acceptance totals. Stack/maps, controller topology,
sole producer discipline and test transport remain explicit assumptions.

