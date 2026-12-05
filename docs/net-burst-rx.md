# Native e1000 receive with a bounded backlog

`make test-net-burst-rx` validates the existing native HIA queue and five
protocol components while the device receives later packets and the CPU
processes earlier ones. The host submits eight frames together, without
waiting for each frame's guest completion marker. It waits for that batch
to finish before submitting the next eight. This establishes a maximum of
eight outstanding frames in the sixteen-slot RX ring.

The same unchanged positive image runs on PC and Q35 at root slot 4,
multifunction slot 4/function 7, behind one bridge, and behind two bridges.
Each run handles 241 interleaved ARP, UDP, ICMPv4, ICMPv6 and NDP frames, produces
121 byte-exact replies, rejects 120 malformed requests, and crosses fifteen
RX and seven TX ring wraps. Fresh random inputs are generated only after
guest readiness.

## Observing ownership while DMA continues

The earlier serial peer used a whole-DMA snapshot comparison. That cannot
distinguish an unexpected CPU write from a legitimate receive into a
different, hardware-owned descriptor. The optional `NET_BURST_RX` fixture
uses a separate, explicitly non-HIA observer with these rules:

* All sixteen descriptor buffer addresses remain exact.
* The current completed RX descriptor and its entire 2 KiB buffer remain
  exact while the protocol executes.
* Every other descriptor already completed in the before-snapshot, and its
  entire buffer, remain exact during a no-write operation.
* The device may complete descriptors that were hardware-owned in the
  before-snapshot and write their receive buffers. It may advance RDH.
* All TX descriptors, TX buffers, reservation holes and boundary guards
  retain their existing exact comparisons. Configuration comparisons retain
  every register except hardware-owned RDH during active receive.
* RX release permits only the current descriptor's eight completion bytes
  to become zero and RDT to become that slot. Its buffer remains unchanged.
  A repeated release must return `-5` without changing observed ownership.

The eight-frame bound matters: the device cannot wrap sixteen slots and
reuse the just-released slot while its release footprint is being checked.
This observer is not valid evidence for an unbounded producer. All original
preflight checks still use the complete DMA snapshot before receive starts.

An independent `BUR1` stream records the frame index, slot, RDH, RDT and
sixteen-bit descriptor-completion bitmap before every protocol invocation.
Each positive run must show at least two simultaneously completed
descriptors. All eight recorded positive runs actually show eight, so the
campaign proves a real queue backlog rather than relying on host send
timing alone. The stream contains 241 records per positive execution.

## Evidence and failure controls

The complete campaign has sixteen PC/Q35 runs: eight unchanged-source
executions and eight executions of four compiled queue mutations. Every
run also completes all thirteen PCI discovery/initialization observations
and six MTA/RCTL observations before traffic starts.

| Compiled defect | Required independent failure |
| --- | --- |
| TX completion incorrectly recycles RX | `FC`: RX completion or tail ownership changed |
| TX descriptor published without its doorbell | `FT`: transmit completion did not arrive |
| RX release omits the receive tail write | `FH`: exact release footprint differs |
| RX release omits completion-state clearing | `FH`: exact release footprint differs |

All eight controls exit through the explicit guest failure path with the
required marker. A host timeout never counts as detection. Positive runs
must complete every request and match the independent byte oracle, not
just report a guest success marker.

The report binds original and mutated sources to twice-compiled empty-PATH
native objects, linked text and boot image hashes. The saved raw PCI, MTA,
backlog and serial observations are in
`validation/five-protocol-endpoint-20261205/`. The original four-protocol
campaign and its default-fixture equivalence proof remain in
`validation/burst-rx-20261205/`.
Disabling the new fixture option produces byte-identical objects in four
existing configurations and a byte-identical complete discovered endpoint
image; that comparison is saved alongside the campaign.

```sh
make test-net-burst-rx \
  HEPTA_COMPILER=/path/to/core/native-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/path/to/kernel-compiler \
  QEMU=/path/to/qemu-system-x86_64
```

This closes the bounded-backlog qualification gap for the existing polling
driver on emulated PC/Q35. It adds no production queue algorithm and does
not establish interrupt service, an unbounded producer, ring-exhaustion
recovery, scheduling fairness, SMP, a kernel neighbor cache, sockets or
physical hardware behavior. Whole-Linux acceptance remains **HOLD**.
