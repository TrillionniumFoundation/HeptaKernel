# Linking the disk-init ELF64 executable with HIA

The x86-64 disk-init builder and compatibility builder accept `--kernel-link`.
It requires `--native-constructors`, `--boot-records`, `--boot-arguments` and
the existing compiler inputs for those options. Omitting the flag retains the
previous executable link and previous reports replay without the new artifacts.

## Object input and executable output

The compiler builds `src/disk_init_kernel_link.hepta` twice. The HIA
constructor linker converts that object into a pinned host library. The only
input to its entry point is a little-endian object count followed by an
ordered sequence of 32-bit byte lengths and raw ELF64 relocatable objects.
The first three are the Multiboot entry, layout data and trap bank. The
remaining inputs are the native providers in their proven link order.
The caller also supplies 1 MiB of workspace and an 8 MiB output buffer.

HIA reads section directories, resolves named definitions and imports,
aligns each text body, fills x86 alignment gaps, applies R_X86_64_32,
R_X86_64_PC32 and R_X86_64_PLT32 relocations and groups HIA ABI sections.
It emits the entry at 0x100010, two PT_LOAD segments, the zero-fill BSS
extent and the section and symbol tables. The fixed layout follows
`arch/x86_64/disk_init_boot.ld` including the 0x400000 writable boundary.
The implementation supports the disk-init ABI and input geometry only.

The preliminary data object survives as `runtime.blank.o`. The existing
HIA record finalizer fills the ten variable ranges and the HIA Multiboot
packager produces the 32-bit image. Rebuild and replay bind the actual input
objects by name and SHA-256 to the linked layout. Independent checks cover
every relocated word, unmodified code range, alignment gap, data buffer,
named symbol, load extent, stack extent and ABI payload. Existing boot,
fault, syscall and callback proofs run on the linked executables.

## Verification

Run the standalone comparison on a compatibility image directory that has
its sibling `compat.json` in the parent. Supply absolute paths. Repeat
`--image` for multiple builds.

```sh
PATH="" "$PYTHON" -ISB tests/test_disk_init_kernel_link.py \
  --disjoint-compiler "$DISJOINT" --image "$BUILD/image"
```

This test obtains provider order from the saved fault proof and the pinned
object inventory. It links the populated runtime object directly and checks
both input rejection and output corruption. System-linked reference images
may differ in global symbol order and string sharing. The test requires
identical named symbol attributes, loaded bytes and HIA sections in that
case. A HIA-linked reference must reproduce the complete file byte for byte.

The 125-provider snapshot-copy build used 128 input objects. Both ELF
images preserve all 591 named symbols and loaded bytes of the reference.
The ELF64 executable reproduces exactly from the populated object set.
There are 479 relocations and 20 HIA metadata sections in this build.
Fresh PC and Q35 runs and replays cover 20 boot paths and two register
paths. Observed stack peaks remain 12,544 bytes for boot, 3,984 for fault
and 25,680 for both syscall and callback paths.

The opt-in path removes the executable link from the system linker. Host
admission and compatibility checks have separate tool dependencies. These
changes concern the disk-init candidate only. Full Linux acceptance remains
on hold.
