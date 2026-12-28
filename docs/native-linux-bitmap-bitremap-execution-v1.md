# Native bitmap bitremap execution v1

The bounded HIA bitremap implementation has completed ordinary native qualification for `native_linux_bitmap_bitremap32_v1` and `native_linux_bitmap_bitremap64_v1`. The exports remap one bit position between two stable readonly captures using the locked Linux reference semantics and independent integer/bit models.

## Implementation and runnable entry

The existing `src/linux_bitmap_bitremap_v1.hepta` remains unchanged: seven functions, 73 blocks, 456 instructions, two exports and zero imports. Each export receives two readonly captures and the original two u64 scalar carriers. The domain is normalized to C int low32; each capture is capped at 4096 bytes and the bitmap domain at 32768 bits. The frozen contract defines signed input, zero-bit, tail-bit, alias and return-value behavior.

`tests/linux_bitmap_bitremap_native_v1.py` is the exact 57159-byte private runner already frozen by the adapter controls, SHA256 `56e2c746cfefd2a15bacada3f8ab05e3db02a94c8562d5bfc96da857d0695433`. Its static admission and machine-runner functions retain their donor inverses. The shared runner and earlier source/adapter preparation documents retain their original bytes and historical stage labels; this document records the subsequent execution.

## Recorded results

| Stage | Observed result |
| --- | --- |
| Complete source controls | 20 tests passed; 65 frozen inputs |
| Source interpreter | 69 parses, 7014 top-level calls, 7006 returns and zero stores |
| Source counterexamples | 36 semantic mutants, 32 parser refusals, 441 observer-pin refusals |
| Complete adapter controls | 16 tests passed; 76 frozen inputs |
| Synthetic adapter streams | 36432 observations and 1024 golden observations |
| Adapter refusal streams | 234 record refusals and 460 native-validator JSON refusals |
| Native build | 2 recorded subject compiles and 1 native admission gate invocation |
| Real host execution | 4554 cases at all 8 offsets: 36432 native calls |
| Per public export | 18216 calls |
| Root and guard comparison metric | 24935296 bytes |
| Independent saved readback | All 36432 calls rechecked; zero new native execution |
| Standalone stack policy | 44176 required bytes within 65536 bytes |

The eight admitted source non-returning counterexample executions have explicit exception/counter records. Source interpreter calls and synthetic observations are separate from the 36432 real native calls.

Source attempt v1 remains FAIL with two mode-check errors: its original worktree inputs had mode 0600 while the frozen pins require 0644. Successful v2 used an isolated materialization with identical bytes and pinned 0644 modes. The original worktree modes were retained. Subsequent missing copies were restored with create-only writes from a second complete frozen snapshot; the input-recovery receipt lists all 10 restored paths and the complete 282-input and 46-stream readback. Both original source reports retain their hashes.

## Complete machine binding

The 32816-byte subject object has SHA256 `3389ba21170391d281cc7e58f10339577b547769ea74f49556dffb9ce969a01d`. Its complete 31322-byte text is bound across the object, linked library and live loaded text: SHA256 `37f57513c518c2a742108b7dfcf436dea98ad853c5fa699b2658910102a5eeb1`.

Build admission observed zero subject library load attempts. Host execution used one sealed library load. The verifier compared both complete readonly roots and all surrounding guards for every case. Saved readback checks the full observation stream and ordered start/return journal under an execution-denying audit hook, with zero new compiler, decoder, library load or subject call.

| Original report | SHA256 |
| --- | --- |
| Build | `c9c515d4f1ebaaad899ae5224eee1c14c90e4fa426377c9a279d7ba57f78aadb` |
| Host | `7aaeac02a10ce09bec963b58563fd9a936bd8c5322d5c21b9a43b215cab5e30f` |
| Saved readback | `f0baff78f64c456eeba5b32be3f1a190d762dd254e411a5a5457238bd19d9290` |

## Reproduction

Use fresh absolute directories outside the checkout, and set TMPDIR to a private 0700 task directory. The portable v2 restorer supplies the original Core bootstrap receipt and all 13 admitted compiler profiles.

```sh
python3 -I -S -B tools/restore_hia_production_runtime_toolchains_v2.py \
  --output /absolute/work/bitremap/toolchains
python3 -I -S -B tests/linux_bitmap_bitremap_native_v1.py build \
  --component bitmap_bitremap \
  --core-compiler /absolute/work/bitremap/toolchains/core/native-compiler-rebuilt-2 \
  --disjoint-compiler-dir /absolute/work/bitremap/toolchains/runtime-v1/profiles/disjoint \
  --output /absolute/work/bitremap/build
python3 -I -S -B tests/linux_bitmap_bitremap_native_v1.py run \
  --build-report /absolute/work/bitremap/build/report.json \
  --output /absolute/work/bitremap/host
python3 -I -S -B tests/linux_bitmap_bitremap_native_v1.py verify \
  --report /absolute/work/bitremap/host/report.json \
  --output /absolute/work/bitremap/saved
```

Complete source controls, synthetic adapter controls, compiler restoration, build, execution, replay, source snapshots, recovery and durable process receipts are under `validation/native-linux-bitmap-bitremap-execution-v1-20261228/`. Concatenate numbered evidence parts, check the archive SHA256 in the index, and check the mode-preserving member manifest. The failed first source attempt remains included.

This qualifies the bounded standalone bitremap leaf. Its original report retains `default_runtime_integrated=false`, `syscall_complete=false`, zero guest executions and `full_linux_acceptance=HOLD`. Default-kernel call-site integration and the remaining Linux source-family inventory are separate acceptance work.
