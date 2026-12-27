# Exporting HIA kernel functions from ET_REL objects

The native constructor path builds `src/disk_init_elf_export.hepta` with
the pinned disjoint compiler. The resulting function accepts a relocatable
kernel object, a requested ASCII symbol and a bounded writable output.
The function publishes the global `f0` entry under that symbol. A malformed
object or name returns -22 before any output write.

The input must have seven ELF64 sections with a single text section,
exactly three symbol records and an empty text relocation section. The
writer removes that empty section, preserves the stack note, emits the
updated string and section tables and copies the original text and symbol
records. The verifier checks all fields, the full text, symbol location,
size, alignment, padding and allowed names. The builder compares independent
runs with different fill bytes and rejects a change beyond the returned
length. It keeps the `*.raw.o` and `*.o` pairs, the HIA writer object and
shared library, and the `native_exports` receipt for replay.

Compare with previous disk-init builds by repeating `--image` as needed.

```sh
python3 -ISB tests/test_disk_init_elf_export.py \
  --disjoint-compiler "$DISJOINT" --image "$IMAGE"
```

The reference test rechecks every saved pair and corrupts ELF fields,
names, payloads and output bounds. The native constructor path also uses
the HIA ELF32 packer. A complete 125-object build ran with `objcopy`
absent from the tool path, reproduced both linked files and passed all
20 general and two register cases on PC and Q35. Earlier builds without
the HIA writer and its receipt remain readable. External linking,
inspection tools and the bootstrap compiler remain required for the
tested construction path. Full Linux acceptance is still on hold.
