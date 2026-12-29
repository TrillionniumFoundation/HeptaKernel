# Native Linux modular vruntime scalar values V1

The locked Linux 7.3.4 fair.c `vruntime_cmp`, `vruntime_op`, `max_vruntime`, `min_vruntime`, `entity_before`, and `entity_key` are compared with exact original C excerpts using local field-only copies (no real runqueue or task). The original full fair.c Git blob was verified via the existing fair-delta source lock. GNU C statement-expression macros and their operation-string behavior are not changed in the reference. The untouched sign of two's-complement subtraction is the semantic focus.

ABI `native_linux_sched_vruntime_values_v1` takes exactly 16 LE bytes, two unsigned u64 times A and B. Returns exactly 72 bytes, nine LE u64 words: unsigned bit pattern of signed A-B; signed comparisons A<B, A<=B, A>B, A>=B as 0/1; original max_vruntime(B,A) and min_vruntime(B,A); entity_before(A deadline,B deadline); entity_key(A vruntime,B zero_vruntime) bit pattern. Wrong shape returns -EINVAL preserving output. All accepted u64 values, including exact half-wrap at 2^63 difference, are preserved. At this ambiguity both directions compare less-than in the original; this is **not** a globally ordered relation and no artificial total order is added. Entity-before ties retain the original absence of a vruntime tiebreak.

Replay:
```sh
python3 tests/test_linux_sched_vruntime_values_v1_native.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/sched-vruntime-replay
```
Optional --original full fair source directory as in fair delta verifies complete source hash and exact excerpts. 20,624 original C GCC O0/O2, arbitrary integer signed-wrap model, native HIA comparisons; bidirectional pairs and ties, exact wrap/half-wrap; 105 guard-preserving shape refusals; five compiled mutation controls. Actual scheduler policy, task order, runqueue tree, fairness, hardware or production deployment is not validated or changed.
