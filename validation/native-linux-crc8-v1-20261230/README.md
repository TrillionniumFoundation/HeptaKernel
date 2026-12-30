# CRC8: original-tool native and audited saved replay

**PASS for this component, with full Linux acceptance still HOLD.** The retained campaign executed 5,414 HIA calls and 5,152 calls to the exact original Linux C functions. All 21,132 attempt/return events, complete backing owners and loaded text checks are retained. These are actual native observations; the separate synthetic transport and source/model preflights are labeled separately.

The 108 frozen inputs total 1,225,154 bytes. The existing 10,549-byte HIA source remains byte-identical. Native reports and their exact source snapshots are retained for the correct module and all nine compiled wrong modules; all three exports are proved in every module. There were 30 successful original-tool compiler attempts, ten gates and 30 export stack proofs. Maximum required stack was 9,904 bytes under the original 65,536-byte policy; correct MSB, LSB and checksum exports required 8,848, 8,944 and 9,808 bytes respectively.

## Actual calls and state

| Scope | HIA calls | Original C calls |
| --- | ---: | ---: |
| Ordinary catalog, retained sequence and wrong modules | 5,163 | 5,124 |
| Protected allocated and raw-null cases | 251 | 28 |
| Total | 5,414 | 5,152 |

Original C produced **581 actual void/None returns** and **4,571 actual unsigned-byte returns**. HIA returned full unsigned 64-bit values; its wrong wide checksum was observed as **4,294,967,540**, while original C returned **244**. The three wrong low32-metadata subjects each returned 7 in safe resident witnesses where correct HIA would refuse; C was skipped under the correct contract.

Both sides used one real captured byte owner for table/data views. The correct campaign observed ten exact-interval aliases and 225 partial aliases on each side, with actual C pointer differences preserved. Thirty-three cases on each side had a common table/data start; this category can overlap the interval categories. Eight calls per side processed the complete 65,536- or 65,537-byte messages. Entire owners, unused bytes and canaries were compared, not only the active table or message.

The 20-call retained sequence preserves 19 physical-state transitions and four explicit caller byte assignments. HIA and C maintain independent actual CRC histories. Their pre-call carries differ in ten retained calls; four carry-consuming calls actually run both sides with different CRC arguments. At retained step 2, HIA's empty checksum updates its carry to 0 while C is skipped and retains 255. After table population, step 4 actually uses CRC arguments 0 and 255, returning 20 and 116. Later steps preserve that difference until an explicit common initial CRC reunites the histories. Population, refusal and C skips never invent or overwrite a checksum return.

The protected worker completed successfully. Its correct HIA and C mappings preserve byte alignment and actual guard geometry. There are 190 actual raw-null HIA calls, including 36 admitted empty checksums, and zero raw-null C calls. All 28 protected C calls are retained, including six void populations and 22 checksums. Reports distinguish table/populate end-at-guard counts from data end-at-guard counts rather than claiming every logical range ends at a guard.

## Reference and replay

The Linux CRC functions are pinned to commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. The reference retains 14 complete original files and 12 exact regions totaling 3,309 bytes, including 754 function bytes. The initial 3,903-byte lock and original permission notices remain preserved. The actual C interfaces are byte pointer/unsigned-byte → void for population and two byte pointers/LP64 size_t/unsigned-byte → unsigned-byte for checksum.

The campaign freshly compiled two identical 13,568-byte C libraries, SHA-256 `b488a230c49fc8761681fa850a851949de43f1177f53b5779432be7411e91595`. Each had exactly the three declared exports and no undefined symbols or `DT_NEEDED`. The separate preliminary pair is preserved separately: four successful C compilation attempts and 14 actual GCC driver processes are retained in total. An initial preliminary external audit compared a `Path` with a string and blocked the first compiler-version query before process creation. Its complete failed report/streams and exact audit correction remain retained; it caused zero compiler starts and changed no qualification source.

Saved replay passed with 85 changed-observation controls, including 68 ordinary and 17 protected controls, and exactly 30 permitted original static-decoder processes. It made **zero new HIA/C calls, compiler invocations or target library loads**. Every decoder is bound to a complete saved `.text` region. The separate independent reader recomputes the actual records and verifies archive members without invoking a decoder or target.

## One exact logical archive

The logical archive is **12,329,324 bytes**, SHA-256 **`ab44831bb167000725c6386848ba552096b1cea3b5daaa67e98d6041996433dc`**, containing **1,929 regular members** and **56,239,648 uncompressed logical bytes**. Every member's complete bytes, hash and mode was reread against the manifest and its live original. The full archive contains builds, source snapshots, original compiler restoration, C compilation inputs/outputs, both raw native journals, event streams, replay audit, process captures, preflights, independent observations and retained preparation history.

The archive is distributed in 2 ordered part(s), each at most 8,388,480 bytes. Parts are byte slices of the original archive; no record was repacked or rewritten.

| Part | Offset | Bytes | SHA-256 |
| --- | ---: | ---: | --- |
| `raw-evidence.tar.xz.part-000` | 0 | 8,388,480 | `5525b6fb1d87b1470619e1146a707ac1e1e320cd3e657fec8e93d3133f8db03c` |
| `raw-evidence.tar.xz.part-001` | 8,388,480 | 3,940,844 | `fc95acdc2080a0158cd5227b76089b19e7f0db57a31a2ac0454864246789b889` |

With every part, `parts.json`, `manifest.json` and `restore.py` in this directory:

```sh
/usr/bin/python3 -I -S -B restore.py \
  --parts-dir . \
  --output /path/to/new-crc8-evidence.tar.xz \
  --receipt /path/to/new-crc8-assembly.json
```

The exact published restorer was actually executed against a fresh output path and the restored archive was compared byte-for-byte with the original. `assembly-readback.json` binds that command, process, streams and result. This verifies archive assembly, not a fresh-location rerun of the native qualification. Original tool, interpreter and runtime paths remain bound by the saved verifier. Full Linux acceptance remains `HOLD`; default runtime and kernel caller integration are unchanged.
