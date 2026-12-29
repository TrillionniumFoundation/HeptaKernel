# Runtime102 regression for the Python import-name cache

This evidence follows the source change published as `2c037518c65bdb6b97b160597ce753410b2550a0`. It qualifies the recorded isolated checkout: base `88be39fad9d1e21a37185c480d8f904d6545804e`, the seven reviewed host import-closure replacements, and `tools/hia_python_imports.py`. It does not qualify every unrelated later main-branch change.

## Observed outcome

The unchanged runtime102 builder accepted the freshly qualified component under the optimized checkout. Its full build and internal gates passed, a separate original `--verify-only` process passed, and all 102 complete object files plus both complete ELF files are byte identical to the frozen runtime102 baseline. The independent saved-byte archive reader also passed.

| Recorded command | Exit | Wall time |
|---|---:|---:|
| Original runtime102 build, including its internal complete gate | 0 | 644.922451921 s |
| Separate original runtime102 `--verify-only` | 0 | 216.054649369 s |

These elapsed times describe these two commands only. This package has no matched unoptimized runtime102 timing measurement and makes no runtime102 speedup claim.

The original builder and all its gates were unchanged: `tools/build_disk_init_anon_config_runtime_v1.py`, SHA256 `5883fab0cedc8cd8e8e227fbac8c852bbef82c17196c05d51a9230b8de833256`.

The source inventory changes from 571 to 572 members. The sole added member is `tools/hia_python_imports.py`; exactly the seven reviewed component import-scanning implementations change bytes, and no prior member is removed. Those seven are callback_finish, callback_observe, device_prepare, exit_publish, fault_publish, import_prepare and paging_start build support. Original reports and frozen inputs retain their original bytes and absolute-path identities. The preceding 21-file runtime101 package was reread and remains unchanged.

## First failure and actual repair

The first unchanged runtime102 command reused the new, fully verified runtime101 report with the old configuration qualification report. It exited 1 at `qualified_component`'s exact source-binding assertion. All 67 configuration dependency files had the same bytes, but all 67 live source identities used a different absolute checkout path. The source, ABI and author binding paths also differed. No new runtime102 image was produced.

That failure, its full stderr, the original input identities, and both audit revisions remain in the archive. No absolute-path gate was removed or relaxed, and no old report was rewritten to impersonate the new checkout.

The original configuration native CLI then ran in the optimized checkout using the original qualified core and disjoint profiles. It executed 246 production calls and 7 incorrect-variant calls against ordinary guarded host-memory buffers. Eight graphs were each compiled twice: 16 HIA compiler invocations and 8 admission/link invocations. The test reports 14 successful initializations and 8 repeat refusals. Numeric address fields are synthetic; actual physical-pointer identity is not qualified.

A separate invocation of the unchanged saved-replay CLI checked all 253 retained observations and 31,590,624 complete before/after bytes. It executed zero new native calls and zero compiler calls. The runtime102 builder's unchanged gates also invoke that frozen saved reader in separate execution-denying processes. Repeated replay checks do not increase the number of unique observations.

## Complete byte identities

The 102 complete object files total 2,448,216 bytes per side. Every object matches, including the additional 11,520-byte configuration object. Detailed comparisons also record ELF sections, executable text and load segments.

| Artifact | Bytes | SHA256 |
|---|---:|---|
| Original runtime102 report | 6,587,501 | `e3cb5b5bb0db0e8f322028703693e606dee5dbd9a348af500a671290f652f7ba` |
| Rebuilt runtime102 report | 6,679,404 | `c5b7f56999b3b417bdcaeac14e3fc80479d08dfc8369baee3e4052c1bbd4967c` |
| Complete linked `guest.elf`, both sides | 2,533,288 | `12c1c601c3e5b2a23c72d841659a74e69bd70ce4dd60dbd539c08d8eaba5d4d3` |
| Complete `guest32.elf`, both sides | 2,527,876 | `f6bdb37707dc72d998ced5b4214908bee99e2f6f8b5f5713db867caf979586ae` |
| Complete configuration object, both sides | 11,520 | `faef58727adbe50bb316dc62f2d284c5a9cf169fd4db17c5c2c37410336f4d09` |

The builder continues to report `runtime_qualified=false`, `default_runtime_installed=false`, and `full_linux_acceptance=HOLD`. This campaign executes zero guests and zero privileged payloads. Ordinary configuration native calls, saved observation replay and static link/proof checks have separate counters.

## Corrected shared-verifier audit

The initial audit incorrectly used a fixed `true` for one `tests/hia_primitives_native.py` inventory-membership field. The corrected audit retains and identifies that original report, then checks the actual original101, rebuilt101, original102 and configuration inventories. The file is absent from all four. The archive reader independently checks those inventories plus rebuilt102 and confirms absence from all five.

The snapshot fetched at commit `2c037518c65bdb6b97b160597ce753410b2550a0` has SHA256 `f5b695232421855524ccd2d09fa9f31c1352621bc898ca08f5759a1f04b3a833`; the frozen checkout version has SHA256 `7b8c800b9a9f77d88d7a9f1838a7b6da1833b8dfa41b2a95a50221174f830c25`. The fetched source and exact diff are retained as data and are not executed. Changes to that standalone primitive verifier receive no qualification from this runtime campaign. A GitHub comparison returned 300 file rows and is not treated as a complete latest-main change inventory.

## Retained evidence and portable byte reader

The archive is 3,598,500 bytes, SHA256 `ecd7ee922b4cf36972b100200b6778e0df31c22e1505a484d930ee348277a5b4`. It retains 1,600 logical original files totaling 101,971,097 bytes, backed by 764 unique content blobs totaling 72,227,535 bytes. Content addressing and XZ compression preserve every retained byte; the index preserves original paths, byte counts, hashes and modes.

The archive retains every regular file in the completed follow-up directory: the failed first attempt; both source audits; the fresh configuration report, all graphs and the complete compressed observation stream; the successful original runtime102 build directory; independent verification logs; acquisition receipts; the driver; and the archive reader. It also retains the original runtime102 top-level report, all 571 frozen inputs, all 102 original objects and both original ELF files. Rebuilt object paths outside the follow-up directory are included explicitly.

The complete original and rebuilt runtime101 top-level reports and prior evidence manifests are included. Full earlier rebuilt-runtime101 intermediate outputs remain in the separately retained prior archive, SHA256 `fb62cf71417c86522a8583bec0a2e399a94705d1147a358b923d4a752d21e6ce`. The 13 qualified compiler profiles remain separate prerequisites for rerunning the original full proof CLIs.

`retain_evidence.py verify` reads only the archive and manifest. It verifies all logical files and content blobs, repeats complete object/ELF byte equality, binds original reports and source inventories, verifies the first failure and audit correction identities, and decodes every retained configuration root to check its byte count and compact-report identity. It executes no archived source, compiler, native payload or guest. It does not rerun the original configuration oracle or complete static proof gate. Their independently executed results remain bound in the retained records.

Run that portable reader from this package directory:

```sh
python3 -I -S -B retain_evidence.py verify \
  --archive evidence.tar.xz \
  --manifest manifest.json \
  --output /absolute/new/path/runtime102-archive-replay.json
```

The original builder and verifier argv, working directory, tool identities and actual exit statuses are preserved in `build-report.json` and `acquisition.json`. The latter binds the prebuild acquisition receipts retained inside the archive. `retention-acquisition.json` holds the archive pack and saved-reader terminal receipts.

Reexecuting the original complete CLIs requires the recorded source checkout, previously qualified rebuilt101 outputs and compiler profiles at their bound paths, or freshly obtained qualification in a new checkout. No relocation or deleted-path shortcut is used.
