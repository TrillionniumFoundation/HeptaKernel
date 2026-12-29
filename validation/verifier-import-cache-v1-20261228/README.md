# Source-byte import cache: equivalence and complete runtime verification

## Result

The cache and seven source-closure replacements passed 12 targeted test groups and seven comparisons against the frozen original AST scanner. The original 101-object runtime builder passed its complete existing gates, including both internal calls to `verify_runtime`. A separate fresh process then passed the original `--verify-only` entry point.

All 101 complete ELF objects, totaling 2,436,696 bytes, are byte-for-byte equal to the retained baseline. Both complete linked ELF files are also identical, including their load segments and metadata. The original baseline report and frozen inputs were reread and remain unchanged.

The runtime source inventory changes from 555 to 556 members: only `tools/hia_python_imports.py` is added. Exactly the seven intended Python component files change bytes; no source member is removed. The original full builder is unchanged at SHA256 `18ea8b8e8d25dc1995c7384ca0905bd8a5bc93b3a0f819f02e80a4409bc483e4`.

This is a verifier implementation change. It adds no Linux behavior, guest execution, privileged execution, default-runtime adoption or acceptance credit. The original `runtime_qualified=false` and full Linux acceptance `HOLD` remain explicit.

## Cache boundary

The cache key is the complete source-byte string. Its value is an immutable tuple of import names returned by the original AST-walk rules. Every closure traversal still resolves each path, checks containment, rereads every visited source, and checks all three candidate locations: repository root, `tools`, and `tests`.

The cache has at most 256 entries. Sources larger than 256 KiB bypass it. File state, negative existence checks, source identities, validator outcomes and proof results are not cached. The helper preserves the existing static import-discovery rules, including their treatment of relative imports; it is not a replacement Python import resolver.

The seven replacements cover callback finish, callback observe, exit publication, fault publication, paging start, device preparation and import preparation. `patch.json` retains every original function, before/after identity and exact-inverse result. Restoring the old function and removing the helper import reproduces each complete original file byte for byte.

## Tests and measured timing

The 12 test groups cover import syntax/order; all three candidate locations and cycles; warm reads and file checks; late-created and deleted dependencies; changed bytes with identical size and nanosecond mtime; syntax-error recovery without caching errors; shared bytes across distinct roots; in-root and escaping symlinks; invalid seeds; the 256 KiB cache boundary; LRU eviction and tuple immutability; and source encodings.

For each real component, the frozen original function is executed on the same current source tree as the cached implementation. A separate process also imports the actual old frozen modules and verifies their original closures. Every before/after closure adds exactly the helper. All original member identities are checked.

The table gives the median wall time across three unprofiled rounds, in milliseconds. “Cold” clears only the Python import-name cache. The OS page cache is not flushed. Imports and complete runtime verification are outside these per-component measurements. Every measured warm call has 145 cache hits and zero new misses. CPU times and every individual observation remain in `benchmark.json`.

| Component | Closure members before → after | Original scanner (ms) | Cached cold (ms) | Cached warm (ms) |
|---|---:|---:|---:|---:|
| callback_finish | 171 → 172 | 394.991 | 390.259 | 32.239 |
| callback_observe | 171 → 172 | 406.640 | 393.859 | 32.664 |
| device_prepare | 172 → 173 | 436.904 | 407.700 | 32.467 |
| exit_publish | 171 → 172 | 408.863 | 396.985 | 32.689 |
| fault_publish | 171 → 172 | 420.899 | 401.517 | 32.279 |
| import_prepare | 172 → 173 | 411.496 | 416.276 | 32.124 |
| paging_start | 173 → 174 | 397.554 | 408.755 | 32.089 |

Cold results include two components that are slightly slower; no uniform cold-cache improvement is claimed. These measurements establish the repeated source-scan improvement, not an equal speedup for the whole build or verifier.

The actual unchanged full builder took **474.563430965 seconds**. The separate original verifier took **112.313595127 seconds**. Both exited 0 with empty stderr. No matched, unprofiled full-verifier baseline was measured in this campaign, so these times are not presented as an end-to-end speedup. The earlier 341-second cProfile diagnostic is not a comparable unprofiled baseline.

## Machine-code and report identities

| Artifact | Bytes | SHA256 |
|---|---:|---|
| Original runtime report | 15,156,757 | `998560d4370cbd3c1934ba864cab17ef59734361eff7eba5eefca8ffe0845069` |
| Rebuilt runtime report | 15,551,744 | `499c4199ccdd5ec3f22e002d30f2d5f835a050ea5a21c1ae83f8c767f566a2ca` |
| Both copies of `guest.elf` | 2,520,224 | `97c4fb5fc4a24824d5ff9a4570a17d1e2af2d95eb7522a055bbc949cd8fdf5db` |
| Both copies of `guest32.elf` | 2,514,896 | `1df60c9e7f38b8da53ee6a2c58f74d10a603a23f62285adad1df42d042186b2a` |

`byte-comparison.json` retains all 101 object comparisons, both complete images, ELF section/load-segment comparisons and the full source inventory differences. Report identities change because the source identities and paths are new. The older report was never rewritten to represent the new build.

## Preserved failure and checkout restoration

The first full-build attempt failed before compilation because the isolated checkout lacked eight original files under `validation/native-vfs-write-commit-20261208/linux-reference`. Its complete report, stdout, stderr and process receipts are retained.

Before recovery, all 555 original source identities were checked. Each missing file had to match both the original frozen input SHA256/size and the current detached Git HEAD blob bytes. Those exact bytes were restored. No unexpected source mismatch was found. `checkout-restoration.json` records all eight files. The successful build used a fresh output directory; the failed directory remains intact.

## Retained evidence and saved replay

`evidence.tar.xz` is **8,180,904 bytes**, SHA256 `fb62cf71417c86522a8583bec0a2e399a94705d1147a358b923d4a752d21e6ce`.

Its lossless content-addressed index describes **23,061 original files / 755,740,939 bytes**. The archive holds **1,033 unique content blobs / 306,803,635 bytes**. Repeated identical content is stored once; every logical file retains its own original path, byte count, SHA256 and mode in `index.json`. A file's complete bytes are the `blobs/<sha256>` member named by its index record. Original JSON fields and absolute paths are preserved.

The archive includes every regular file beneath the successful fresh-build directory, the complete failed first-build directory, all original source snapshots and receipts, and the original baseline's complete top-level report, 555 frozen source inputs, 101 objects and both ELF files. Older baseline intermediate build directories are outside this comparison archive. The 13 qualified compiler profiles remain separate prerequisites for rerunning the complete original static gate.

The saved reader verifies the archive and index identities, all 1,033 blobs and all 23,061 logical records. It then compares all 101 complete object payloads and both complete ELF payloads, rechecks source and report bindings, and checks the recorded unit/component results and successful CLI receipts. It executes no compiler, frozen module, kernel payload or guest. Its PASS is a saved-byte replay; it does not count as another execution of the original full proof gate.

## Reproduce

Use new output paths; the scripts refuse to overwrite retained results. The complete recorded original compiler arguments are in `build-report.json`.

Run the targeted ordinary Python checks:

```sh
python3 -I -S -B tests/test_hia_python_imports.py \
  --output /absolute/new-unit-report.json
```

Add all four integration inputs to repeat the seven real-closure comparisons and three-round timings:

```sh
python3 -I -S -B tests/test_hia_python_imports.py \
  --patch-report /absolute/import-closure-patch.json \
  --before-source /absolute/before-source \
  --baseline-root /absolute/baseline-runtime/inputs \
  --baseline-report /absolute/baseline-runtime/report.json \
  --rounds 3 --output /absolute/new-complete-test-report.json
```

Run the unchanged original full build, separate original verification and byte comparison with the original qualified profiles:

```sh
python3 -I -S -B validation/verifier-import-cache-v1-20261228/run_full_build.py \
  --repo /absolute/repo --profiles /absolute/qualified-profiles \
  --baseline-report /absolute/baseline-runtime/report.json \
  --patch-report /absolute/import-closure-patch.json \
  --output /absolute/new-full-build
```

Replay the saved bytes without compilation or execution of any retained payload:

```sh
python3 -I -S -B validation/verifier-import-cache-v1-20261228/retain_evidence.py verify \
  --archive validation/verifier-import-cache-v1-20261228/evidence.tar.xz \
  --manifest validation/verifier-import-cache-v1-20261228/manifest.json \
  --output /absolute/new-saved-replay.json
```
