# Fresh ext2 openat string-provider qualification — 2026-12-28

This evidence comes from a new native run on ai395 after the earlier execution host became unavailable. The earlier source/campaign archive was not recovered and its observations are not reused here.

The current candidate source is exactly derived from frozen v2, preserving 51 complete function bodies, changing only the public symbol and captured-path helper. The actual source SHA-256 is recorded in summary.json. The complete original linear-directory provider and six-export string provider are linked as a three-object ordinary native graph.

## Observed results

- Fresh public candidate calls: **477**; fresh original v2 calls: **477**.
- Primary cases per implementation: 236 parent-v2, 216 retained-v1, 17 capture-boundary cases.
- Protected-page cases per implementation: 8, at NUL offsets 0, 1, 5, 12, 22, 63, 255 and 4095. The page immediately after NUL was inaccessible while the public view still declared 4096 bytes.
- Native prelink: 3 candidate objects, 10 ABI records, 2 declared external relocations; complete executable and metadata bytes checked before loading.
- Required stack: **64288 bytes**, matching original v2, within the unchanged 65536-byte policy budget.
- Saved replay: PASS; 2862 complete root observations rechecked; ten altered claims rejected. No subject compilation, subject library loading, subject native calls or guests occur during replay. Two host disassembly readers recompute stack proofs for the original saved images.
- Source snapshot: 61 files. Guest execution and production-runtime installation are not claimed. Full Linux acceptance remains HOLD.

## Archive

raw-evidence.tar.xz contains the complete successful campaign, saved replay, the eight new source/support files, a member byte/SHA-256 manifest and the earlier failed attempt report plus its original runner. Every archive member was read back and matched before publication. The failed attempt exposed a fixture-construction keyword collision; it was fixed before a new complete r2 run. It does not contribute successful qualification counts.

Reports preserve the real absolute execution identities. Replaying these saved reports requires their recorded paths, compiler identities and source cohort to remain available. A portable fresh reproduction uses tools/ext2_typed_openat_string_v1.mk or the explicit commands in docs/native-ext2-typed-openat-string-v1.md, with qualified core/views/disjoint compiler directories and a new output directory.
