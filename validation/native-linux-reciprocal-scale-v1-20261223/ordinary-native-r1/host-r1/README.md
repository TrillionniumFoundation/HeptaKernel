# Reciprocal scale: actual ordinary HOST result

The frozen ordinary native HOST request completed successfully: **8,097 calls**, one scalar export, one library load, and alignment offset 0. This evidence applies to the isolated reciprocal-scale component accepted by the preceding BUILD.

## Actual result

| Item | Observed value |
| --- | ---: |
| Native calls | 8,097 |
| Observation records | 8,097 |
| Started/returned journal records | 16,194 |
| Compared buffer-root bytes | 0 |
| Original stdout / stderr | 110 / 0 bytes |
| Original process files | 13 files, 43,649 bytes |
| Original HOST files, including both complete streams | 17 files, 3,958,114 bytes |
| Original journal | 2,237,135 bytes |
| Original observations | 1,672,448 bytes |

Every original observation was checked with an integer-preserving JSON reader. The full raw u64 arguments remain intact; independently computed low-32-bit multiplication followed by a 32-bit right shift equals every recorded result. All journal entries form ordered started/returned pairs with the same identifiers, export and offset as the observation stream.

The complete raw records include 256 boundary rows, 4,096 high-six-bit Cartesian rows, 480 power rows, 193 threshold rows, 2,048 raw-pair rows and 1,024 paired-alias rows. These are the original 8,097 rows, including their existing labels and repeated values.

## Provenance and retained originals

The original request, start response, authoritative terminal record, full process streams, process files, report and raw JSONL page responses are retained privately. Public report and process documents are explicitly labeled projections; their hashes are separate from the original hashes. The original PREP future-request file is a separately retained auxiliary input.

Two collector runtime resets occurred. The original process-capsule write acknowledgment remains UNKNOWN, and the critical-capsule original acknowledgment was lost. Complete existing capsule bytes were recovered with fixed-version reads and exact hashes; no duplicate producer or replacement output was created. Later page groups retain their original write acknowledgments. The recovery note and final private index state the remaining receipt limitations.

## Scope

This component has no buffer roots, so offset 0 and zero compared root bytes provide no buffer-alignment qualification. The private runner is bound to the frozen BUILD lineage; this run does not qualify the current shared runner or a whole kernel.

SAVED is a separate request and needs its own actual evidence. No source suite, VM, model or producer was replayed by the collector. Guest execution, default-runtime integration and syscall completion remain false, and full Linux acceptance remains **HOLD**.

Both original raw streams are fully retained privately. The exact 1,672,448-byte observation JSONL is also included publicly after a full field and privacy scan; its original integer text is unchanged. The journal and operational capture capsules remain private. A separate compressed raw archive is outside this HOST capture.
