# HIA parallel copies on disjoint control-flow edges

The combined listmount and statmount images originally placed the GDT at 0x403000 and 0x405000. Both builds failed the boot record check. The writable region must still begin at 0x400000, the kernel must still end at 0x4d2000, and all earlier profile hashes must remain valid.

## Why the copy is safe

In the disjoint compiler each SSA slot spans 16 bytes. A scalar uses the low word. A view uses both words. For an edge with source IDs S and target block parameter IDs D, the compiler checks every source against every destination before emitting a direct copy. When S and D have no common member, writing any prefix of D cannot alter any of the values still to be read from S. Each destination is a distinct block parameter. This also permits a source to be read twice. If there is any overlap, the entire edge uses the original two-pass scratch transfer. The test rotates three values on a loop back edge that would lose data under a naive sequence of writes.

The new header selects the optimization for borrowed-view providers only. The generator leaves all frame sizes, call conventions, loan checks, result locations, and legacy disjoint output intact. The compiler header still uses the prior lowering to make the seed and three successor executables byte-identical.

## Measured text size

The four provider objects for the statmount profile total 549,977 bytes before the change and 447,371 bytes afterwards. The combined ELF fits below the original writable region with the GDT and kernel end at their required addresses.

| Provider | Prior text bytes | Direct-copy text bytes |
| --- | ---: | ---: |
| File | 203814 | 167148 |
| Metadata | 108556 | 86702 |
| Process | 192688 | 157604 |
| Accounting | 44919 | 35917 |

## Reproduction

Use the Hepta authoring checkout pinned in the disk compiler input manifest and its qualified disjoint producer.

```sh
python3 -ISB tools/rebuild_disk_init_edge.py --root "$HEPTA" \
  --disjoint-compiler "$DISJOINT" --output "$BUILD"
python3 -ISB tests/test_hia_edge_copy.py --compiler "$BUILD/compiler-rebuilt-2" \
  --disjoint-compiler "$DISJOINT"
```

Append `--verify` to the first command to recheck the executables without rebuilding. The test checks 4096 scalar rotations, 1025 borrowed views including length zero, six rejection controls and identical legacy object bytes. The object with the direct-copy fixture has 1097 text bytes, down from 1251. This result measures code size only. The reserved scratch space remains in place for overlapping transfers.
