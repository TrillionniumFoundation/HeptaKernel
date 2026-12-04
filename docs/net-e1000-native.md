# Native HIA e1000 DMA queues and Ethernet echo

`src/net_e1000_queue.hepta` executes PCI configuration I/O, device MMIO,
descriptor accesses and ordering fences through the locked kernel profile.
`src/net_ethernet_echo.hepta` uses the ordinary Core compiler to transform
actual received bytes into a reply. Boot, resource provisioning, mappings
and independent hardware observations remain architecture code.

## Provisioned device and ABI

The fixture exclusively owns PCI `0:3.0`, identity `0x100e8086`, BAR0
`0xf0000000`, PCI command `6`, DMA base `0x400000` and MAC
`52:54:00:12:34:56`. The caller supplies usable device MMIO attributes and
coherent DMA mappings. Address equality does not establish those obligations.

| Region, relative to DMA base | Offset | Size |
| --- | --- | --- |
| RX descriptors | `0x0000` | 16 × 16 bytes |
| TX descriptors | `0x1000` | 16 × 16 bytes |
| RX buffers | `0x2000` | 16 × 2048 bytes |
| TX buffers | `0xa000` | 16 × 2048 bytes |

The module exports these scalar SysV functions returning `u64`:

| Export | Arguments | Result |
| --- | --- | --- |
| `f0` | `base, dma` | `0`: initialization complete |
| `f1` | `base, dma, slot` | `0`: pending; `14..1518`: RX length |
| `f2` | `base, dma, slot, length` | `0`: TX descriptor published |
| `f3` | `base, dma, slot` | `0`: pending; `1`: TX complete and RX recycled |

Negative errno values use two's-complement `u64`: `-22` for incorrect fixed
addresses, slot ≥16 or TX length outside 14..1518; `-16` for actual IF=1,
already-enabled initialization, or non-idle TX ownership; `-5` for device,
geometry or descriptor inconsistency. Every call checks IF and its fixed
addresses/slot before device or descriptor access. This is an exclusive
BSP owner contract; SMP, NMI and hot-unplug ownership are separate work.

Initialization verifies the actual PCI identity, BAR and command, requires
RX/TX disabled, and initializes only the two descriptor arrays. Every RX
descriptor has its slot's buffer address and zero length/status; every TX
descriptor starts completed with DD=1. Packet buffers and DMA gaps remain
unchanged. HIA masks interrupts, sets link-up control and MAC, installs both
256-byte rings, programs `RDH=0/RDT=15/TDH=0/TDT=0`, writes TIPG `0x60200a`,
fences and enables RCTL `0x04008002` and TCTL `0x4010a`.

Live checks cover both ring bases/lengths, all head/tail ranges, RCTL, TCTL
and MAC. RX polling validates the descriptor address, DD/EOP, error bits
and length, fencing before consuming the completed length. TX submission
requires `TDH=TDT=slot`, the expected buffer address and DD; it writes
length/command `0x0b`, clears status, fences and advances TDT modulo 16.
Completion requires the submitted tail, completed TX head/descriptor,
valid RX and `RDT=(slot+15)&15`. Only then does it clear RX length/status,
fence and recycle the slot. Repeating a recycle fails the ownership check.

## Core Ethernet transformation

The Core helper exposes `f0(frame:readbuf, output:mutbuf, unused:mutbuf)`
returning `u32`. It checks input length 14..1518, output capacity, an empty
unused buffer and EtherType `0x88b5`, in that order, before any output write.
It swaps both six-byte MAC addresses, preserves type/payload, and leaves
the output tail untouched. Results are `0` success, `1` short output,
`2` nonempty unused buffer and `6` invalid length/type. The caller provides
disjoint valid input/output buffers, as the fixture's RX/TX areas do.

## Executable evidence

After reproducing both locked compilers:

```sh
python3 -B tests/test_net_e1000_native.py \
  --compiler-dir .toolchain/kernel-compiler \
  --legacy-compiler .toolchain/compiler/native-compiler \
  --output build/net-e1000-native

python3 -B tests/test_net_e1000_qemu.py \
  --compiler-dir .toolchain/kernel-compiler \
  --core-compiler .toolchain/compiler/native-compiler \
  --qemu qemu-system-x86_64 --output build/net-e1000-qemu
```

The host/native gate passed **4,559** independent byte-model cases, **7**
protected-page calls, **10** privileged type/effect/profile refusals and
two compiled echo mutants. Every admitted length has exact, spare and
insufficient output-capacity cases. Protected-page calls test exact end
boundaries and inaccessible inputs on preflight refusal paths. Reports
bind source/object/text identities, the unchanged runner and both compiler
locks. The executed shared object retains the Core object's complete text.
Receipts are in `validation/net-e1000-native-20261204/`.

The independent QEMU peer sends 40 variable-length frames per positive
board, spanning 60..1518 bytes and two complete ring wraps, and compares
every returned byte. PC and Q35 both returned all 40 expected replies.
The full device campaign passed the following 24 scenarios:

| Scenario | PC and Q35 cases | Required observation |
| --- | ---: | --- |
| Native queue and echo | 2 | All 40 responses match the external peer's expected bytes |
| Invalid RX address, length, EOP, error or ring geometry | 10 | Explicit native refusal; DMA and configuration remain unchanged |
| Deleted RX enable, TX doorbell, RX tail or status clear | 8 | The corresponding independent observer fails at its exact stage |
| Removed MAC swap or corrupted payload | 4 | All 40 packets complete, but every external byte comparison fails |

The peer chooses a fresh seed only after observing guest readiness and
records the input/output bytes and digests. A timeout or unrelated CPU
fault cannot satisfy a mutation control. Initial admission also covers
unmapped incorrect MMIO/DMA arguments, IF=1, reinitialization, invalid
slots and invalid lengths. Whole DMA snapshots and modeled configuration
register snapshots establish refusal preservation.

The linked image contains each native object's entire unchanged text;
reports bind both compilers, subjects, fixture, linker, runner and Make
module. Both compiler identities and all executable inputs are checked
again after the campaign. The source-exact device receipt, raw guest logs,
Make output and four failed development receipts are in
`validation/net-e1000-dma-20261204/`. Run both gates with
`make test-net-e1000`; `.github/workflows/net-e1000.yml` runs them on main.

## Remaining qualification boundaries

QEMU's tested e1000 model omits TIPG from its register operation tables.
Independent readback is zero even though HIA executes the programming
write. TIPG is excluded from this DMA geometry contract; inter-packet-gap
readback and physical wire timing remain **unqualified**. The model also
schedules its receive-queue flush 1,000 virtual milliseconds after RCTL
writes. The runner's 25-second host deadline remains a failure boundary;
timeout never establishes success.

Dynamic PCI allocation, IRQ-driven networking, IOMMU isolation, SMP,
device removal, physical-device qualification and Linux sockets/protocols
remain open. Compiler pins, the RF frame contract and full-Linux HOLD
verdict are unchanged.

The descriptor/register reference is Intel's
[PCI/PCI-X Family of Gigabit Ethernet Controllers Software Developer's Manual](https://www.intel.com/content/dam/doc/manual/pci-pci-x-family-gbe-controllers-software-dev-manual.pdf),
sections 3.2.3, 3.3.3 and the register descriptions. The tested model is
[QEMU 10.0.13 e1000.c](https://github.com/qemu/qemu/blob/v10.0.13/hw/net/e1000.c);
its register operation tables and `set_rx_control` explain the TIPG and
startup limitations above. The peer uses the four-byte network-order frame
length implemented in
[QEMU 10.0.13 socket.c](https://github.com/qemu/qemu/blob/v10.0.13/net/socket.c).
