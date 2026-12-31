# Native Linux CRC7 evidence — 2026-12-30

The original pinned Linux CRC7 C translation unit and the two new ordinary HIA exports completed the local native comparison campaign. A separate saved-reader process replayed the complete retained schedule without executing either CRC7 subject. Both processes exited zero with empty stderr; their captured argv and exit statuses are retained.

## Actual completed returns

| Phase | HIA returns | Original C returns |
|---|---:|---:|
| Scalar one-byte export | 65,792 | 65,792 |
| One-byte buffer export | 65,792 | 65,792 |
| Other bulk, empty and refusal cases | 2,448 | 2,432 |
| Retained streams and whole-buffer comparisons | 36 | 36 |
| Protected normal returns | 19 | 14 |
| Compiled incorrect controls | 4 | 0 |
| Total completed returns | **134,091** | **134,066** |

The 65,792 byte cases include all 65,536 original u8 seed/byte pairs and 256 full-u64 narrowing pairs. Both byte exports execute every pair. All 256 seeds, including odd seeds, are also tested with zero counts. Invalid extents are refused before access and are not passed to the original C API, which has no captured-length argument.

There are **21 protected cases: 19 normal HIA returns, one expected HIA SIGSEGV and one expected C SIGSEGV**. C returns normally in 14 of those 19 return cases. The two faults are separately reported and are not included in the completed-return totals. Full owner bytes and guards are checked after each ordinary HIA and C call, and valid protected buffers are read-only.

Four source-compiled incorrect modules are detected: wrong polynomial, wrong extent comparison, cleared initial seed low bit, and right-aligned result. The four retained streams each execute eight chunks plus a whole-buffer check, passing actual prior HIA and C states independently. Loaded HIA text, original C text and its original 256-byte table are captured before and after.

## Provenance and compiler result

The baseline is `gregkh/linux` commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. Original `lib/crc/crc7.c` and `include/linux/crc7.h` bytes are bound by SHA-256 and Git blob identity. The complete unchanged C unit is built twice through small ABI/type/module-metadata adapters; both complete libraries match and all **26** compiler dependencies are retained.

HIA source SHA-256: `287396dd8b04d723e7a3aaed557cfe3fa21568c16b56113ff164ae7c966d2727`. The correct closed two-export object contains 2,783 text bytes. Its maximum analyzed required stack is **8,944 bytes** under the existing 65,536-byte policy. No existing compiler, production source or acceptance gate was replaced.

## Complete archive

`complete-campaign.tar.xz` contains the complete correct HIA build, complete original-C build and dependencies, native campaign and its four wrong builds, all saved raw observations, before/after bytes, source snapshots, logs and launch receipts. Every one of **224 regular members** was read back and compared byte-for-byte and by mode; zero mismatches occurred. `manifest.json` records each source path, archive name, size, mode and SHA-256.

- Archive size: **1,144,448 bytes**.
- Archive SHA-256: `01cbc76ba544f99648b59033df4d3a10dae970a12981941ecacda20c1e613d39`.
- Uncompressed member bytes: **6,288,316**.
- Campaign source closure: **66 files**.

Original reports retain absolute output and compiler paths. The compiled tools are supplied by the existing pinned restoration capsules; they are not duplicated in this archive. Saved replay does not silently relocate paths or reconstruct a different toolchain.

## Scope

This is ordinary x86-64 native component qualification. It adds no default-kernel caller, MMC/SD driver integration or guest execution. Full Linux acceptance remains **HOLD**. This directory records no GitHub Actions run.

## Independent root review

`root-review-r1.json` records a further saved replay under an audit hook admitting only exact resolved GNU inspection-tool paths and rejecting subject-library loads or direct launches. The successful read used five objdump subprocesses, zero compiler invocations, zero native subject calls and zero guests, and recovered the same return counts. Its initial audit attempt refused GNU objdump's resolved executable name; the auditor was corrected to the actual resolved inspection-tool paths. Component sources and original acceptance gates were unchanged. The complete original review receipt is included in the archive.

## Native CI entry

The existing Core/disjoint restoration layout can execute this campaign with:

```sh
/usr/bin/python3 -I -S -B tests/test_linux_crc7_v1_native.py \
  --core-compiler "$LINUX_NATIVE_WORK/toolchains/core/native-compiler-rebuilt-2" \
  --disjoint-compiler-dir "$LINUX_NATIVE_WORK/toolchains/runtime-v1/profiles/disjoint" \
  --output "$LINUX_NATIVE_WORK/campaign"
/usr/bin/python3 -I -S -B tests/replay_linux_crc7_v1.py \
  --report "$LINUX_NATIVE_WORK/campaign/report.json"
```

Use an output outside the checkout and GNU C/binutils already required by the other native jobs. Keep the complete work directory in a tar archive so executable modes survive artifact upload. Add the CRC7 report's source-input keys to both push and pull-request path triggers along with the existing restoration catalog dependencies. This is an entry guide; no GitHub Actions execution is claimed.
