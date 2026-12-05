# Runtime native HIA PCI discovery and e1000 initialization

`src/x86_e1000_discover.hepta` discovers the actual e1000 through typed PCI
configuration I/O. `src/x86_e1000_pci_discovered.hepta` initializes that device,
and `src/net_e1000_discovered_queue.hepta` binds every queue operation to the
result. The executing image contains no prescribed e1000 BDF. One exact image
runs at seven different placements, including a high device slot,
multifunction functions 1 and 7, a secondary bus, and two nested bridges.

The discovery image uses the existing locked kernel compiler. Port accesses
are `x86.io.in32/out32`; initialization adds typed `in16/out16` for the command
register. Physical workspace and queue accesses use the same typed 32-bit
memory operations already used by the DMA driver. No instruction-byte arrays,
host-generated BDF answers or external discovery adapter implement these paths.

## Discovery contract

The scalar export accepts the caller-reserved workspace address `0x500000`
and extent `784`. The network fixture maps and reserves this physical RAM
separately from code, stacks and DMA. Other addresses or extents return `-22`
before access. IF must be clear; IF enabled returns `-16` before any workspace
or configuration access. Discovery never executes CLI or STI.

Discovery is read-only with respect to **PCI configuration data**. It writes
its bounded RAM workspace, selects configuration addresses through CF8, reads
CFC, and restores the exact original CF8 value on success and failure. Its
successful first 16 bytes are:

| Offset | Field |
| --- | --- |
| `0` | Mechanism-1 BDF address, with enable bit and zero register offset |
| `4` | Actual firmware-assigned BAR0 |
| `8` | Index of the selected bus in the traversal witness |
| `12` | Zero, reserved |

The remaining workspace contains a 256-byte visited-bus map and up to 32
16-byte bus records. Each bus record holds the bus number, subordinate limit,
intersected memory window, and parent bridge BDF. Failed scans clear the
published first 16 bytes; admission failures leave the entire workspace
untouched.

The implementation starts at bus 0, scans device slots 0 through 31, and
checks all eight functions only when function 0 advertises multifunction.
Absent functions are identified by vendor `ffff`. Standard type-1 PCI bridges
extend the traversal using the actual primary/secondary/subordinate registers.
The primary bus must match the current bus; secondary numbers must advance;
subordinate ranges must remain inside the parent's range. A repeated secondary
bus, inconsistent bridge class/header or malformed numbering returns `-71`.
The queue rejects a 33rd discovered bus with `-28` before writing beyond its
reserved extent.

Bridge memory decoding must already be enabled. The bridge's nonprefetchable
memory window is intersected with all ancestor windows. The selected e1000's
entire 128 KiB BAR must fit in that route. Candidate devices must be
`8086:100e`, Ethernet class, normal type-0 header, and a 32-bit nonprefetchable
BAR aligned to 128 KiB. The mapped profile admits BARs between `0xc0000000` and
`0xffe00000`. No matching supported candidate returns `-19`; multiple eligible
candidates return `-17`. The scan finishes its traversal to establish
uniqueness before permitting initialization.

This is bounded discovery over firmware-configured PCI bridges. It does not
assign bus numbers, allocate system-wide PCI resources, reprogram bridge
windows, support CardBus/ARI, handle hotplug, or synchronize CF8 across CPUs.
Callers own configuration access, use one CPU, and initialize before queues
start. Whole-Linux acceptance remains **HOLD**.

## Initializing the discovered device

The initializer accepts the discovered BDF and BAR as scalar arguments. It
rechecks BDF encoding, address geometry, vendor/device, class, header and the
current BAR. A different current BAR returns `-116` without configuration data
writes. It disables command decoding, checks zero readback, enables command
`6`, then verifies both command and BAR. The original BAR and bridge windows
remain unchanged, which allows the same code to operate behind the firmware's
existing bridge route.

A programming failure restores the original command and checks command/BAR
readbacks. Verified rollback returns `-5`; an unverified restore returns
`-121`. Command writes are 16-bit, so adjacent PCI status is untouched. IF and
CF8 are preserved on every return.

The queue implementation consumes the native discovery record. Every exported
operation checks the reserved context address, bound BAR, BDF encoding, DMA
reservation, slot, record index/reserved fields and IF before touching device state.
Initialization also independently verifies the selected device's actual
identity, BAR and enabled command. The existing queue and DMA algorithms are
retained, including exact RCTL `0x04008002`, independent TX completion and RX
release. The new source contains no fixed `00:03.0` lookup.

`HEPTAKERNEL_NATIVE_E1000_DISCOVERY` selects this path in the existing network
fixture. `NET_LOAD_MMIO` reads the BAR produced by native discovery;
`NET_QUEUE_CALL` passes the context to the new queue exports. Explicit mode
setup maps that discovered BAR's 2 MiB page before MMIO access. The ordinary
fixture and the earlier fixed-location native PCI profile remain available as
regression configurations.

## Independent hardware evidence

The complete campaign runs **50 PC/Q35 executions**, with **374 observed native
calls**, **1,358 externally sent ARP frames**, and **686 exact external replies**.
The original positive image is byte-identical across all seven placements:

| Placement | Selected address |
| --- | --- |
| Root bus, device 3 | `00:03.0` |
| Root bus, device 4 | `00:04.0` |
| Root bus, device 30 | `00:1e.0` |
| Multifunction, function 1 | `00:04.1` |
| Multifunction, function 7 | `00:04.7` |
| One PCI bridge | `01:04.0` |
| Two nested PCI bridges | `02:04.0` |

These expected addresses are used only by the host oracle after execution.
They are not compiled into the image or supplied to the guest discovery call.
A separate oracle reconstructs the traversal witness from independently read
configuration bytes and compares the entire 784-byte native workspace.

For each native call, the independent observer snapshots all present functions
on buses 0 through 3, including every 256-byte configuration space, and records
absent functions. Before/after comparison covers the complete observed
inventory. Discovery permits no configuration-data change. Initializer
admission refusals likewise permit none; successful initialization permits
only the selected device's command word to become `6`. The observer also
captures IF, CF8, exact return values, and workspace boundary canaries.

Each successful image executes four discovery admission refusals, discovery,
six initializer refusals (IF, BDF alignment/width, BAR alignment/width, stale
BAR), initialization, and idempotent initialization. Actual DMA begins only
after these 13 calls pass. The independent peer then sends 97 fresh frames,
including 48 malformed ARP requests interleaved with valid requests; 49 exact
replies must emerge. Seeds are generated after guest readiness. The original
ring wrap, DMA completion, nonmutation and release checks remain active.

Further original-source cases cover no e1000, a wrong device, and multiple
matches on the root bus, across multifunction slots, and across buses. Four
explicit typed-HIA test setup programs create bad bridge primary/subordinate
numbering, disabled memory decode, and an excluding memory window **before**
the discovery snapshots. The unchanged discovery source must refuse these
actual configurations without altering them.

Nine source controls remove high-slot scanning, multifunction traversal,
bridge traversal, uniqueness, IF admission, workspace admission, CF8 restore,
device enable, or stale-BAR admission. Every changed program is detected by
explicit guest failure and independent state comparison. A timeout never
counts as success. Only unchanged-source runs establish the original code's
behavior; controls remain identified separately in the report.

## Reproduce

```sh
make test-net-discovered-pci \
  HEPTA_COMPILER=/path/to/core/native-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/path/to/kernel-compiler \
  QEMU=/path/to/qemu-system-x86_64 \
  DISCOVERED_PCI_OUTPUT=/path/to/fresh-output-directory
```

The report binds each original or changed HIA source to its empty-PATH
reproducible object, linked text, final boot image, hardware snapshots and
external packet receipts. `.github/workflows/net-discovered-pci.yml` runs the
complete target and retains its artifacts. The local campaign uses QEMU
10.0.13; this is emulated PC/Q35 evidence, not physical-hardware qualification.

## One discovered device with all native protocol components

`make test-net-discovered-endpoint` links discovery, BAR-preserving PCI
initialization, discovered-context queue guards, selective MTA programming
and the complete ARP/UDP/ICMPv4/ICMPv6/NDP endpoint. A single unmodified positive
image runs on all seven topologies on both PC and Q35. Per run, 241 frames
produce 121 exact replies and 120 refusal/recovery pairs. Ten compiled
protocol mutations are detected on relocated, multifunction and bridged
placements, making 34 mixed-protocol runs in total.

Eight additional adaptive peer runs use a second fixed image, across root
slot 4, function 7, one bridge and two bridges on both machines. Each peer
waits for the actual Neighbor Advertisement, learns its Target Link-Layer
Address and target IPv6, then constructs an Echo request and validates the
reply. Inputs are not constructed from a host-provided device BDF or BAR.
The discovered context is produced by native guest configuration reads.

Every run includes all 13 independent discovery/initialization observations
and six complete MTA/RCTL observations. The actual discovered BAR is passed
through the queue and multicast paths; no F0000000-only multicast guard is
introduced. Protocol object text remains bound to the same composed source.
Source-bound reports and raw receipts are in
`validation/five-protocol-endpoint-20261205/`. The older fixed-BDF adaptive peer
also passes its four regression runs after the optional topology parameter
was introduced.

The same checkpoint adds eight ARP-to-ICMPv4 learned-peer executions and
sixteen bounded eight-frame burst executions with all five protocol bodies.
The earlier four-protocol discovery evidence remains under
`validation/discovered-endpoint-20261205/`.

This closes dynamic resource binding for the bounded polling endpoint. The
separate [bounded burst qualification](net-burst-rx.md) then checks concurrent
device receive while the CPU handles earlier packets. Interrupt-driven
service, resource allocation, SMP access, physical device behavior and full
Linux networking remain outside these results.
