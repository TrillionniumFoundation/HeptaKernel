# Owned-page pathname metadata native checkpoint

The current HIA frame adds owned output for `stat`, `lstat` and `newfstatat`,
retaining the fixed pathname-input window and unchanged native metadata policy.
The [contract](../../docs/native-disk-init-owned-stat.md) explains full-word
request restoration, metadata-before-output ordering and bounded partial-copy
semantics. Full Linux acceptance remains HOLD.

This [receipt](report.json) records actual host/native execution and prepared
disk programs. It records zero guest executions and claims no remote CI pass.

| Campaign | Observed result |
| --- | --- |
| Source-bound default image | BUILT and independently VERIFIED; 77 native objects |
| Ordinary unchanged gate24 | 15 objects, 24 ABI records, 9 relocations |
| Compiled caller with instrumented imports | 582 calls; 1,227 imports; 50,154,432 compared root bytes |
| Actual native metadata and original path owner | 77,171 calls; 18,645 native differential comparisons; 652,432,864 root bytes |
| Retained positional providers | 9,762 calls; 129,334,438 root bytes |
| Retained sequential providers | 26 cases: 26 preflight, 12 stage and 19 commit calls |
| Prepared PC/Q35 inputs | Four planned boots; 146 planned returns; no guest execution |

Image SHA-256:
`0ea0e18e3b963e1cfb1b06210197686560097331dbe3eb9e0f089fccc95de298`.
Its measured end is `0x3fa000`, leaving 20,480 bytes before the unchanged
`0x3ff000` DMA reservation. The original 64 objects and all ten compiler
identities remain retained; shared providers require complete byte equality.
No source validator, compiler lock, graph capacity or layout assertion was
weakened. The first and second image builds are byte-identical; the second
binds the final make integration. Every evidence scope remains separate from
the earlier 76-object positional checkpoint.

## Retained complete native evidence

The seven ordered `native-evidence.tar.xz.part-00` through `part-06` files
retain 11,345 regular files (359,403,811 expanded bytes), including native
objects, exact source snapshots, complete traces, failed attempts and logs.
Every archived file was read back and checked against its byte count and
SHA-256. The [archive receipt](archive-receipt.json) records each part's hash;
`native-evidence-manifest.json.gz` retains the complete individual-file index.

Reconstruct the 14,642,212-byte archive by concatenating the seven parts in
order. Its SHA-256 is
`c23f5af628101d17535e6c1cebd3b89c1606d02f6b6d58bf29d9fa3d01f8b7b0`.
The archive also contains its uncompressed manifest. Absolute provenance
paths in original reports are retained; relocation-independent replay is not
claimed. This archive contains no new guest execution evidence.
