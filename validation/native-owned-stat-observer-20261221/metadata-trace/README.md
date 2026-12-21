# Complete native metadata trace

This is the lossless trace from the qualified metadata observer at `owned-stat-oracle-fix/metadata-native-r1`. The accompanying main report and dual-source verifier receipt are retained in the parent directory.

The campaign executed 85,293 native calls: 33,321 packet constructions, 33,321 normalized metadata calls, 18,645 retained pathname-owner differential calls, and six incorrect-normalization controls. It compared 708,442,176 complete root bytes, with the original pathname owner checked against its unchanged independent model in every applicable fixture.

There are exactly four declared divergences in this finite 33,321-fixture corpus: stat and lstat on `/` and `//alpha`. The retained raw pathname owner returns EOPNOTSUPP for these fixtures; the normalized newfstatat owner succeeds. The current observer independently checks both results and requires every other differential to remain exact. This is a host-authored normalization campaign, not evidence that a guest executed every fixture.

The complete 33,321-line JSONL stream is 1,806,708,141 bytes. Its lossless XZ encoding is 1,086,276 bytes, SHA256 `be6953258344035a7b71b1ac99ece08137ddae8e734921f5674a321d53753b93`. The original gzip is 33,421,949 bytes, SHA256 `2b4d0467a33a0865ceb780ced14ccc13e7b48edbe31c486f20bd9f1776986382`.

Run `python3 -I -S -B restore_trace.py --output /absolute/new/path/complete-calls.jsonl.gz` to restore and verify the exact original gzip. The script verifies the XZ, complete raw stream and line count, and final gzip identity. Exact reconstruction was independently executed with Python 3.14.4 and zlib 1.3.1. The preserved original header and line-write pattern are recorded in `trace-encoding.json`.

The runtime's original full verifier ran before and after the native campaign from its original source directory. The current observer and retained native modules have separately recorded actual `__file__` identities; all 553 native build inputs remain byte-identical. No source paths, receipts, ABI checks or native verifier functions were replaced.

Guest qualifications have their own receipts. This native capsule grants no guest, scheduler, SMP or complete Linux qualification; full Linux acceptance remains HOLD.
