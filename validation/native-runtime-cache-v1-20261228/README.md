# Native runtime cache and verifier observations

The original managed-cache initializer and the unchanged `test_disk_init_build_cache.py` command both completed with exit code 0. The cache test reused the selected revision, preserved the complete reports and both images, and recomputed the required boot-stack proof.

The four original proof-readback controls rejected a missing proof, an altered bound, a candidate-only proof and a missing policy input. Their exact exceptions and results are retained. The original test reports zero guest boots and does not qualify power-loss durability or general failure injection.

## Recorded cache identity

The single selected revision is `20261229T043525Z-37c31f186e7c`. Its stable links, initialization/build artifacts, original source inputs, complete CLI streams, controller terminal receipt and test results are retained.

| Artifact | Bytes | SHA-256 |
|---|---:|---|
| ELF32 boot image | 2,514,896 | `1df60c9e7f38b8da53ee6a2c58f74d10a603a23f62285adad1df42d042186b2a` |
| ELF64 linked image | 2,520,224 | `97c4fb5fc4a24824d5ff9a4570a17d1e2af2d95eb7522a055bbc949cd8fdf5db` |
| Selected build report | 15,582,161 | `b0ba508a1d2cea8386a1d01719cf9e06050b3f9438c810c68549f57e33f2f89f` |

This is the 101-object managed runtime cache. It is separate from the 102-object guest configuration matrix in `validation/native-runtime102-production-v1-20261228`.

## Measured verification cost

A separate read-only invocation of the unchanged full runtime verifier completed successfully under Python cProfile. It checked the existing `runtime101-r1/report.json` and launched no native or guest campaign.

This single recorded run took 341.028 seconds of wall time, with 340.236 seconds reported by cProfile and 1,226,428,656 recorded calls. The retained profile shows repeated static-import parsing, AST walks, file reads and nested provider verification. Full function statistics and the original binary profile are included.

These are measurements of this execution and environment. This package does not claim a speedup or change any validator, compiler, source-discovery rule or mandatory proof.

## Complete retained bytes

The capsule contains 22,357 regular files, four original cache symlinks and 763,758,331 logical file bytes.

The published `raw-evidence-compact.tar.xz` is 3,601,084 bytes, SHA-256 `3d8372641abf57bc97f6e5146e005afdc8d96ec8e6ac05dfdd1aa05560f5c960`.

Lossless recompression reduced the original 42,305,592-byte XZ file. Both archives decompress to the **identical complete 823,070,720-byte tar stream**, SHA-256 `b3c48e26d9d3dd9061d6051f3c2b964cc9deb8a872f28721be62a6a03f8fe9ea`. No file, report field, observation or original source byte was removed. `recompression.json` records both compressed identities, the dictionary setting, full stream equality and the successful complete-member verification.

The dependency archive, already published at commit `18350b9e122c0421acffe547db7861a9565d1346`, retains the original baseline, compiler profiles and source closure:

`validation/native-disk-init-exec-frontier-v1-20261228/raw-evidence.tar.xz`

Its SHA-256 is `21c2ce3e229a035b62c4b3e0a30d3aabcbdeab0bc5d7634f527574fce37c5cd4`. Both files must be present for the verification command.

## Verify

From the repository root:

~~~sh
python3 -I -S -B validation/native-runtime-cache-v1-20261228/capture.py --verify validation/native-runtime-cache-v1-20261228/raw-evidence-compact.tar.xz
~~~

The reader checks every complete file and symlink record, the dependency identity, report consistency and the complete terminal exit observation. It does not rerun a compiler, native target or guest.

`delivery-summary.json` identifies the compact delivery. `original-capture-summary.json` preserves the initial capture summary unchanged; `capture-acquisition.json` records its command and successful exit. Original reports retain their absolute paths and exact source identities. Byte inspection is available from this checkout; repeating the original cache test requires restoring its recorded paths and dependencies.

Full Linux acceptance remains HOLD.
