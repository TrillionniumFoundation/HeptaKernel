# File-exec QEMU resolution evidence — 2026-12-30

Local validation passed for the two changes in `changes.patch`: the file-exec workflow restores its already-pinned emulator and passes explicit launcher/ELF paths; the paging-mode test accepts a `--qemu-binary` basename through PATH lookup before applying the unchanged SHA-256 assertion. This record does not claim a GitHub Actions run.

## Actual execution accounting

| Existing campaign | Result |
|---|---:|
| Native exec-image harness | 1,685 checks |
| Ordinary file-exec regression | 18 guest runs |
| Paging-mode matrix | 16 guest runs |
| Native O_TRUNC regression | 22 guest runs |
| Total | 56 guest runs; 1,874 admitted frames |

The native harness reports checks, not a count of native function invocations; its counter includes a compiler-profile refusal check. The 18 ordinary runs are embedded in the paging report and counted once. Paging includes four current-subject refusal/retry runs and four historical wrong-mode counterexamples. The ordinary and O_TRUNC campaigns retain eight and twenty compiled-control guest runs respectively.

## Archive contents and readback

`complete-campaign.tar.xz` preserves the entire paging output (489 regular files), the entire current `build/` output (392 regular files), both campaigns' stdout/stderr, native objects/images/observations, the independent review, restored-QEMU reports/launcher/manifest, toolchain reports, both pre-change files, the patch, and repository source inputs. It includes the 29 and 37 original build-input hashes, the 39 and 35 normal-object source hashes, the paging source closure and QEMU restoration inputs. `source-bindings.json` records 293 successful source comparisons covering 163 unique source files.

All **1097 regular archive members** were read back and compared byte-for-byte and by mode with their original inputs; there were zero mismatches. The finalized copy was additionally checked against the verified archive SHA-256. `manifest.json` lists every member, byte count, mode, hash and source. No test, compiler or guest was run to construct or read back this archive.

- Archive size: **1,144,860 bytes**.
- Archive SHA-256: `a473b3ea0dac0d5f3ebd816f43091ee016a60ca47e47dacbd4453d253d53273f`.
- Uncompressed regular-member bytes: **88,036,859**.

## Command provenance and the basename case

`launch-records.json` records root's original tool-transcript commands from sessions **82269** and **56840**, both reported with exit status zero. The first prepended the restored emulator directory to PATH and passed `--qemu-binary qemu-system-x86_64`; the completed campaign records the resolved restored ELF identity. These launch commands come from root's tool transcript/context. The reports themselves do not capture their initial argv.

The QEMU ELF remains pinned to `d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067`. Both the pre-execution assertion and final identity reread remain intact. The retained launcher also validates its captured executable, loader, libraries and firmware against its original manifest.

## Dependencies and scope

The complete QEMU installation is not duplicated. Its source capsule remains `validation/native-ext2-dir-fd-owner-guest-20261222/independent-six-object-r2`, restored by `tools/restore_hia_qualified_qemu_v1.py`. Toolchain restoration reports and the relevant restoration sources are retained; compiler binaries are not duplicated. The source repository contains the pinned restoration capsules. Original reports retain absolute scratch paths and this archive does not pretend to relocate those paths automatically.

An incomplete gzip attempt encountered a full workspace volume and was removed. The final xz archive was created and read back on the separate `/tmp` volume, then copied here with an additional SHA-256 comparison.

The evidence establishes these local bounded campaigns and the CI path fix. Remaining assembly includes bootstrap, syscall capture/return, fixture orchestration and independent mode observation. `all_target_code_hia` remains false and full Linux acceptance remains **HOLD**.
