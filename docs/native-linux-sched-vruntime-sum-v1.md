# Native copied non-paranoid weighted vruntime sum arithmetic

Ports only the original Linux `__sum_w_vruntime_add` and
`sum_w_vruntime_sub` scalar value arithmetic, with supplied copied values.
No actual queue insertion/removal, tree, paranoid re-shift traversal, task,
kernel memory, atomic or scheduler access is implemented. Original C
warning is captured as a local numerical predicate instead of emitted.

Input exactly 56 LE bytes: mode 0 add or 1 subtract, weighted sum bits,
weight sum, zero-vruntime, entity vruntime, raw entity weight, shift 0..10.
Output 48 LE bytes: effective weight, key bits, weighted product bits,
updated sum, updated weight, original add warning predicate (zero on sub).
The original shift floor and unsigned modulo product are retained. Add uses
original signed-long addition to the weighted product and rejects undefined
signed overflow before writes; subtract uses original unsigned arithmetic
conversion and wraps. Warning reflects original top-two magnitude/sign bits.

Replay:
```sh
python3 tests/test_linux_sched_vruntime_sum_values_lp64_v1_native.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/vruntime-sum --original /path/fair
```

10,927 original C O0/O2/UBSan/HIA/model accepted cases, 1,890 warning
predicates, 1,363 domain and 70 shape refusals, four compiled mutants and
byte-identical cold objects. No actual scheduler or production adoption.
