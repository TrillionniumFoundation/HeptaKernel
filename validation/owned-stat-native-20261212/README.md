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
