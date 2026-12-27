# HIA short encodings for split file operations

Add `--short-file-ops` to the existing split file build with
`--short-views-compiler "$OUT/short/compiler-rebuilt-2"`. The file group
also needs its normal compiler, original task and file profile. The
default run uses the original providers.

Each provider must first match its existing source and object lock and
reproduce on the short compiler with its legacy header. Changing only the
HIA mode header then selects the shorter addressing forms. The build
requires two identical generations and a complete instruction-by-instruction
comparison, including every control-flow target, export and relocation.
The original `native/` group stays available for revalidation. The selected
objects reside under `short-file-ops/`.

Run a native comparison on an existing verified parent compatibility build.

```sh
python3 -I -S -B tests/test_disk_init_short_file_ops.py \
  --build "$PARENT" --compiler "$OUT/short/compiler-rebuilt-2"
```

The `pipe_vmsplice` run linked 125 objects and exercised 818 vmsplice
frames, including end-of-page cases. It checked 112,459 instructions and
rejected 15 corrupted objects. The cumulative host regression exercised
795,092 frames across 112 profiles. The matrix reconstructs the active
providers for its original ABI tests. All tests bind the actual selected
exports and the resolved linked calls.

| Slot | Provider | Old .text | New .text |
| ---: | --- | ---: | ---: |
| 102 | File operations | 175211 | 157604 |
| 103 | Metadata | 104390 | 93858 |
| 104 | Process | 157604 | 141167 |
| 105 | Accounting | 169616 | 153160 |
| 106 | Event | 99623 | 89804 |

The five-object group saves 70,848 aligned bytes. Combined with 77,952
bytes from the short VFS group, the 125-object image saves 148,800 bytes.
The end of `.rodata` moves from 0x3f7990 to 0x3d3450, leaving 183,216
bytes before 0x400000. The measured stack peaks are unchanged at 15,024
boot bytes, 3,984 fault bytes and 70,384 syscall and callback bytes. The
PC and Q35 guest campaign covered 20 ordinary boots plus 2 distinct
register fault boots with strict replay. Full Linux acceptance remains HOLD.
