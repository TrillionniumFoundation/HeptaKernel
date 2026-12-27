# HIA ELF32 Multiboot packing

The native constructor lane compiles `src/disk_init_elf32.hepta` twice with the
pinned disjoint compiler. Both ET_REL outputs must equal the recorded digest.
The native writer translates linked ELF64 into `guest32.elf`. It has no file
handles. The caller supplies bounded byte buffers, compares two runs with
different output fill bytes and verifies the loaded payloads and every ELF
field independently. The ELF32 packaging step needs no external converter.

The writer is specific to the disk-init image. It checks the entry at
0x100010, the Multiboot header, the two PT_LOAD regions at 0x100000 and
0x400000, table widths, addresses and payload bounds. The sole permitted
high symbol is the absolute HIGH_ALIAS constant. Its low word is zero in
ELF32. Other lossy conversions fail. The linked long-mode code stays intact.

Run the reference comparison with one or more previously accepted image
directories. Each must contain `guest.elf` and `guest32.elf`.

```sh
python3 -ISB tests/test_disk_init_elf32.py \
  --disjoint-compiler "$DISJOINT" --image "$IMAGE"
```

Build the disk-init guest with the existing `--native-constructors` path and
the same bootstrap compiler. Inspect the `multiboot_elf32` receipt and retain
`multiboot-elf32.o` and `multiboot-elf32.so` alongside the linked images for
CPU replay. Older evidence remains readable without the receipt and both
writer artifacts. Current native builds require all three.

The 125-object slot VM configuration reproduced both the ELF64 and ELF32
outputs byte for byte. PC and Q35 ran 20 general cases and two register
cases, including replay. This only qualifies the tested disk-init path.
External linking and toolchain bootstrap are separate dependencies. Full
Linux acceptance remains on hold.
