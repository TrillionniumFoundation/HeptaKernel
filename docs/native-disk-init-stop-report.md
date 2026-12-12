# Native disk-init stop diagnostics

`src/disk_init_stop_report.hepta` implements the fixed disk-init diagnostic
line directly in native HIA. It accepts two unsigned 64-bit values and sends
the complete line to debug port `0xe9`:

```text
disk-init stop phase=0x0000000000000002 status=0x0000000000000006
```

The line contains exactly 66 bytes, including its final newline. Both values
always occupy sixteen lowercase hexadecimal digits, including leading zeroes.
The implementation owns the fixed text, digit conversion, output sequence and
interrupt-state admission. It has no input pointer, external import or dynamic
allocation.

## Contract

The separately locked `hepta.hia.program.kernel-tlb.v1` compiler builds
`f0(phase:u64,status:u64) -> u64`. The SysV input registers are RDI and RSI;
RAX contains the result. A consumer may rename the public ELF symbol while
retaining the complete native text.

| Result | Meaning | Debug output |
| --- | --- | --- |
| `0` | The complete fixed line was emitted | Exactly 66 bytes |
| `16` | IF was enabled on entry | No bytes |

The first operation that reads architectural state samples RFLAGS. The IF
guard precedes every port write. The function preserves IF, the caller stack
and the six SysV callee-saved integer registers. Arithmetic flags are ordinary
call-clobbered state. The caller supplies CPL0, a valid stack and exclusive
ownership of the output port for the entire line, including against nested
fault and NMI writers.

The private digit helper shifts by 60, 56, ..., 0. It emits one nibble per
iteration and stops at zero before subtracting again. Its checked shifts
require the HIA `trap` effect; every shift in this fixed loop is within the
64-bit width. The public entry consequently declares `effects(privilege,trap)`.

This function returns; it does not halt the CPU, free resources, acknowledge
interrupts or decide whether the kernel can resume. It does not use the test
exit port. Those decisions remain with its caller. An OUT instruction has no
device-delivery acknowledgement, so return zero describes the completed
instruction sequence under the port contract, rather than persistent delivery
to an arbitrary physical console.

The machine-readable contract is
`compatibility/disk-init-stop-report-abi.json`.

## Independent qualification

Run with the unchanged kernel-profile compiler and pinned QEMU:

```sh
python3 -B tests/test_disk_init_stop_report.py \
  --compiler-dir /absolute/path/to/kernel-compiler \
  --qemu /absolute/path/to/qemu-launcher \
  --qemu-binary /absolute/path/to/qemu-system-x86_64 \
  --output build/native-stop-report-guest
```

The output directory must be new. The test validates the compiler lock,
compiles the complete checked-in source twice with an empty `PATH`, and
compares the resulting objects. It retains the source inputs, compiler/tool
identities, command outputs, native disassembly, complete guest images and
observed debug bytes.

The independent Multiboot fixture supplies real CPL0 calls. It emits no bytes
to `0xe9`; the host compares the complete captured stream with Python's
independent 64-bit hexadecimal formatting. The fixture verifies RAX, RSP,
RBX, RBP, R12–R15 and the IF bit after return. Its `0xf4` test termination
device is confined to the fixture and is absent from the HIA owner.

Both ELF64 and converted ELF32 images must contain the entire original native
text without changes. The observer also checks the actual relative call
target, every allocated section's loaded bytes and matching image load
extents. A link that merely contains an unused native object cannot pass the
call-target check.

The initial campaign passed 18 fresh QEMU boots across PC and Q35. Eight
success cases on each board cover zero, all-one values, all sixteen digit
values, leading zeroes, bit 63, alternating patterns and actual runtime-shaped
phase/status values. These sixteen successful calls compare all 1,056 output
bytes. One IF-enabled case per board observes status 16, preserved IF and an
empty stream.

## Default-runtime adoption

The default `fatal_status` path disables interrupts and preserves its original
phase and status before calling this unchanged owner. The wrapper saves R12,
aligns the call stack to sixteen bytes and restores both the original RSP and
R12 after return. A separate 16-byte diagnostic root records the invocation
and full-width result. Every result leads to the existing terminal halt;
the wrapper never recursively reports a reporting error. The assembly text
and hexadecimal helpers, fixed strings and all debug-port writes are removed.
Exact argument loads, call, result publication, stack restoration and halt
bytes are bound in both ELF64 and ELF32 images.

The [complete checkpoint](../validation/native-disk-init-stop-report-20261212/README.md)
retains 38 default-runtime boots and the independent eighteen-boot campaign.
The 38 boots comprise twelve ordinary disk boots, twelve read-only-media
boots, six process exits, four early CR3 refusals and four actual CPL3
exceptions. Twenty-four fatal stops each call the native reporter once and
emit their exact 66-byte line; normal execution and process exits leave the
reporter unused. The runtime and process programs execute 766 syscalls with
760 returns.

The four exception cases use UD2 and INT3 on both PC and Q35. UD2 delivers
`#UD(0)`; under the current DPL0 IDT policy, CPL3 INT3 delivers `#GP(26)` after
the vector3 software attempt. The observer compares the hardware log's fifteen
integer registers, RIP, RSP and flags separately from the full 256-byte fault
record. It also compares the original 176-byte IST frame, exact restored RSP,
all callee-saved registers, saved R12 and aligned call-return slots, loaded
user pages and immutable runtime text. The current fault-record capture itself
still uses assembly. These tests establish a bounded stop path, not recovery
or signal delivery.

Serial/UART drivers, a general panic subsystem, nested-output synchronization
and the complete Linux rewrite remain separate requirements. Full Linux
acceptance remains **HOLD**.
