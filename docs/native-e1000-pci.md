# Native HIA e1000 PCI configuration

`src/x86_e1000_pci.hepta` replaces the configuration and enable sequence that
the network fixtures previously performed in GNU assembly. The exported HIA
function executes the locked kernel profile's typed `x86.io.in32`,
`x86.io.in16`, `x86.io.out32` and `x86.io.out16` operations. Its original native
text is linked into the actual Ethernet, IPv6 and ARP device images. There are
no embedded instruction bytes, host foreign calls or assembly data writes
implementing this transaction.

This is a boot-time driver contract for one known device, **PCI 00:03.0,
8086:100e**, on the single-CPU PC/Q35 fixtures. It does not enumerate arbitrary
PCI buses, allocate system-wide address space, support hotplug or synchronize
multiple CPUs accessing the shared configuration ports. Callers must own PCI
configuration access and call before starting this device's queues. Whole-Linux
acceptance remains **HOLD**.

## Contract

The SysV export takes two `u64` arguments: the mechanism-1 configuration address
`0x80001800` and the owned MMIO base `0xf0000000`. Other values, including values
that would match only after truncation, are rejected. The native function reads
IF before doing any port I/O and requires it to be clear. It never issues CLI
or STI and preserves the caller's IF bit on every return.

After preserving CF8, the function independently reads the vendor/device ID,
Ethernet class and normal header type. It admits only a 32-bit nonprefetchable
memory BAR0 with the fixed profile's 128 KiB alignment. It saves the original
BAR0 and command register, disables decode and bus mastering, checks that the
command readback is zero, writes BAR0, verifies the complete BAR readback, then
enables memory decoding and bus mastering with command `6`. The final command
must read back as exactly `6`. Successful configuration intentionally clears
the prior command's other bits, matching the existing native queue contract.

Command writes use **16-bit port I/O**. They do not write the adjacent status
word. BAR and configuration-address writes use 32-bit I/O. CF8 is restored to
its exact entry value after every path that accesses configuration space.

| Result | Meaning | Configuration data on return |
| --- | --- | --- |
| `0` | BAR0 and command readbacks match | BAR0 is `0xf0000000`; command is `6`; other configuration bytes unchanged |
| `-16` | IF was enabled | No configuration I/O |
| `-22` | Target or aperture argument is outside this profile | No configuration I/O |
| `-19` | Device identity, layout or existing BAR attributes are unsupported | No configuration data writes |
| `-5` | A programming readback failed; rollback verified | Original BAR0 and command restored |
| `-121` | Rollback could not be verified | Caller must stop using this device; the original configuration is not guaranteed |

Rollback disables decoding, restores the saved BAR0 and command, and reads both
back. This reports an unsuccessful rollback separately from an unchanged-state
failure. The fixture stops if any required result or state invariant is wrong.

## Actual device execution

Set `HEPTAKERNEL_NATIVE_E1000_PCI` when compiling either
`tests/fixtures/net_e1000.S` or `tests/fixtures/net_ipv6_e1000.S`, and link the
native object plus `tests/fixtures/net_native_pci_observer.S`. The latter is an
explicitly non-HIA **observer**. It reads configuration data and emits binary
receipts; it never writes PCI configuration data. The selected boot transport
has no output instructions using DX, so its former assembly PCI programming
sequence is absent. The default fixture path remains available.

The observer records all 256 PCI configuration bytes before and after every
call, the result, both IF observations and both CF8 observations. It selects
CF8 `0x8000187c` before entry so a missing restore cannot accidentally match the
transaction's last selected register. Receipts use a separate debug port from
the existing network peer. Both the guest observer and an independent Python
comparison check the exact allowed configuration footprint.

Each positive image first executes eight unchanged-state admission cases:
IF enabled, wrong BDF, wrong aperture, unaligned aperture, wide BDF, wide
aperture, zero BDF and zero aperture. It then configures the actual e1000 twice,
including the already-configured but still idle case. Existing native queues
start afterward and exchange fresh traffic with the independent socket peer.

The complete campaign has **34 PC/Q35 executions and 284 observed native
calls**:

| Campaign | Board executions | Required observations |
| --- | ---: | --- |
| Ethernet, IPv6 and ARP positive images | 6 | 436 externally sent frames; 260 exact replies; malformed protocol frames remain dropped |
| RTL8139 at 00:03.0 and e1000 moved to 00:04.0 | 4 | `-19`; unchanged configuration; no packet readiness or transmission |
| Five programming-effect controls | 10 | Missing disable, BAR write, enable, memory decode or bus master causes `-5` and exact original-state restoration |
| Seven admission/readback/rollback controls | 14 | The independent observer detects the missing IF/base/CF8 guard, missing readback or damaged rollback; explicit guest failure, never a timeout |

The controls compile changed **HIA source**, rather than patching native bytes.
Only the unchanged source's successful and refusal executions establish its
behavior. Six additional compiler refusals cover the ordinary profile,
missing privilege effect, wrong port width, wrong output width, wrong input
result width and unsupported output width.

The external packet campaign retains the existing independent byte oracles.
Ethernet exchanges 40 frames per board; IPv6 sends 81 frames including 40
drop/recovery pairs; ARP sends 97 frames including 48 such pairs. Packet seeds
are generated only after the guest signals readiness. Queue wraps, DMA
completion and exact reply bytes remain exercised by the original fixtures.

## Reproduce

Use the two existing pinned compiler locks. The kernel compiler directory must
pass `tools.bootstrap_hia_kernel.validate_compiler`; changing only the compiler
executable is insufficient.

```sh
make test-net-native-pci \
  HEPTA_COMPILER=/path/to/core/native-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/path/to/kernel-compiler \
  QEMU=/path/to/qemu-system-x86_64 \
  NATIVE_PCI_OUTPUT=/path/to/fresh-output-directory
```

The target records native source/object/text/image hashes, empty-PATH compiler
reproducibility, typed I/O instruction widths, all binary PCI observations,
packet bytes and machine commands. It rejects timeouts and retains failed
observations. `.github/workflows/net-native-pci.yml` runs the complete campaign
and uploads its evidence.
