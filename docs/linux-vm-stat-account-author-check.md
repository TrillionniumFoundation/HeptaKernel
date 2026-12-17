# Deterministic author checks for the two VM accounting snapshots

The frozen Python author reproduced all eight source products exactly in one write invocation and one check invocation. Both isolated processes returned zero. This evidence concerns Python parsing and deterministic source generation; it contains no HIA interpreter, native compiler, linker, component entry, provider, library load, or guest execution.

The original source package and its pending-review historical manifest remain unchanged. The independent source review is a separate record, Git blob `caab6f3c41d18713d9d39478f010403aa7262ec3`, with status `STATIC_SOURCE_REVIEW_PASS` and no blocking findings.

## Fixed material

| Material | Exact identity |
|---|---|
| Source author | `f8faa97e9d457c9afe346bf3c22a593d0d4521db`; 68,944 bytes; SHA256 `328137680f12c716e674f25df31166ba094ed4d53dd336a2e5f4fbdd885e0998` |
| Source delivery manifest | `dd11be8604b8bb5dec381f89e7560583c050723d` |
| Shadow-disabled HIA | `9bdf4fe6f3b9682cf3186bc9d574a6fb99109449`; 8,233 bytes |
| Shadow-enabled HIA | `f22a6887e224d9533dc6829eac1f2ec20e4dfbae`; 8,242 bytes |
| Author-check runner | `c61ae88292a23592d11c6cc1b83c0ef8dff41293`; 17,313 bytes |
| Actual combined receipt | `48c1382db27d4c055f286e3005ed6511614fba2f`; 14,804 bytes; SHA256 `9c7b98d17d7d729615dd2241f2584aa8ea5c6fda0c210769e0cc599a76f31b37` |

The author binds 22 retained inputs totaling 589,044 bytes. The outer runner also binds the generated source definitions and static evidence, for 33 material files totaling 846,105 bytes. Every material file was reread after the write/check pair. Each produced HIA file, ABI, conditional source proof, document, and input manifest matched the frozen bytes.

## Actual invocations

The runner was invoked with Python `-I -S -B`. It parsed the frozen author's AST once and launched exactly these two author modes under the same flags:

1. Write: `--root SOURCE --output-root GENERATED --report write.json`.
2. Check: the same arguments with `--check` and `--report check.json`.

The full executable paths, argument vectors, process identifiers, empty-PATH environment, exit statuses, and stream identities are retained in the [combined receipt](../validation/linux-vm-stat-account-author-8180/report.json). The actual output directory was `/tmp/heptakernel-8180-analysis/vm-stat-account-author-01`; this path is preserved in the original reports.

The AST receipt records Python 3.12.16, 2,943 AST nodes, and the author's 15 top-level functions. The AST dump SHA256 is `5c69cd20addc1dbb5d27ac91b2532da3341a677eedc694ca3604ab6dbb09187e`. AST parsing did not execute the author.

Both child stdout streams equal their corresponding original report bytes. Both child stderr files are real, retained zero-byte files. The outer tool observed exit zero and a short combined PASS summary; it did not capture separate outer stdout/stderr files. The accompanying tool-observation record says this explicitly.

## Preserved source boundary

Each component still has five HIA functions, 23 blocks, 85 typed instructions, one store instruction, 23 terminators, and 12 local call sites. There are no imports or range loans. Four private function bodies remain exact retained sources; only the public snapshot transition is new.

The interface remains one read-only 48-byte observation and one disjoint mutable 32-byte output, four SysV machine words, a private u32 status, and effects read/write/trap. Reading all six observation words before output does not relax the original borrowed-view disjointness contract.

The two profiles preserve the pinned Linux exec-before-stack-before-data order and modulo-64-bit signed-delta conversion. They do not choose the running kernel configuration, authenticate an MM or its counters, perform live READ_ONCE/WRITE_ONCE, or publish physical mappings. Original compiler and bounded source-model results, if produced later, require their own exact-byte receipts and do not rewrite this author-only evidence.
