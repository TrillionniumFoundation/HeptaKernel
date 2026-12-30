# CCITT and ITU-T HIA source implementation

Status: **source model qualified**. Original C compilation/execution and HIA native qualification are pending. Full Linux acceptance remains **HOLD**.

The implementation contains four exports and 22 basic blocks in an 8,461-byte HIA program. Its SHA256 is `0069422c07adb95d7216551358785a4b65668ecfedd3391d16c1bdbf7733fc07`.

| HIA export | Parameters | Declared physical words | Basic blocks |
| --- | --- | ---: | ---: |
| native_linux_crc_ccitt_v1 | data:readbuf, nbytes:u64, raw_crc:u64 | 4 | 8 |
| native_linux_crc_ccitt_byte_v1 | raw_crc:u64, raw_byte:u64 | 2 | 3 |
| native_linux_crc_itu_t_v1 | data:readbuf, nbytes:u64, raw_crc:u64 | 4 | 8 |
| native_linux_crc_itu_t_byte_v1 | raw_crc:u64, raw_byte:u64 | 2 | 3 |

CCITT applies the reflected right-shift recurrence with polynomial 0x8408. ITU-T applies the left-shift recurrence with polynomial 0x1021 and narrows each feedback step to 16 bits. Initial CRC carriers use their low 16 bits; scalar byte carriers use their low 8 bits.

Bulk entries check the complete u64 count against the captured view length before any load. A zero count returns the normalized initial CRC without access. Invalid extents return the complete u64 representation of -22. There is no captured-length policy cap, truncated low-32 count check, internal call, or store in the authored program. Native ABI behavior is a later qualification stage.

## Exact reference material

Four complete Linux files from commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d` are retained under `tests/linux_reference/crc_ccitt_itu_v1_locked/`. Both original 256-entry tables, bulk functions, inline byte functions and original notices are preserved.

The 14,530-byte source lock is the separately reviewed reconstructed candidate from the recovery snapshot. It is not the inaccessible earlier 12,296-byte lock. Its current source-only review verifies four complete files and 14 exact regions / 5,090 bytes. The original-C type dependency closure and compiled table mappings have not been qualified by this source run.

## First actual source campaign

GitHub Actions [run 52854919687](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/52854919687), attempt 1, executed at isolated commit `8850893fec57feaaeb27ea5b08672eb49c2de528`. Its tree contained nine frozen inputs, one controller, one workflow, and two descriptive files. The author and source test each ran exactly once.

| Observation | Actual result |
| --- | ---: |
| Author elapsed seconds | 0.064272720 |
| Source test elapsed seconds | 11.137893271 |
| Bulk source-VM calls | 8,842 |
| Scalar-byte source-VM calls | 9,570 |
| Total source-VM calls and returns | 18,412 |
| Extent refusals | 168 |
| Empty-input calls | 112 |
| Bytes loaded | 104,284 |
| Stores and internal calls | 0 |
| C/HIA compiler, original-C, native-HIA and guest calls | 0 |

Six completed groups cover both complete tables through bulk and byte entries; all low CRC bytes with five high-byte values; complete u64 carriers; exact load traces and owner canaries; full-width extent refusals; 8,193-byte retained owners with four-part continuation and 257-byte scalar/bulk composition; and exact metadata types with unchanged inputs.

The interpreter recorded 1,173,516 block visits and 13,387,902 instructions. These are interpreter counters, not native performance measurements. The call/load counts were independently tallied from the declared test loops without rerunning the VM.

## Evidence

Complete evidence is in `validation/native-linux-crc-ccitt-itu-v1-source-20261230/`. The original log carries a 53-part capsule: 160,028 serialized bytes, 21 regular files and 116,208 logical file bytes. It includes all 12 source inputs, generated HIA/ABI/LICENSE, separate raw stdout/stderr, process identities, exact commands, timing, source reports and the controller/workflow.

The final r2 file-only reader checks capsule framing, exact number tokens, duplicate JSON keys, canonical base64, whole and per-file identities, the original input freeze, both raw streams, author/VM results and their execution boundaries. The r1 reader and its first readback remain as history; independent review added the final r2 bindings. The CI and source VM were not rerun for reader improvements.

## Remaining qualification

Next steps are the original-C dependency and ABI qualification; actual compiler/ELF checks for both external constant tables; HIA native build and original-C differential execution; deliberately wrong-source and saved-observation controls; then the public Make entry. Coverage counters and the production default are unchanged by this source-only publication.
