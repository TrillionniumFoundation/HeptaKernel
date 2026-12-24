# Native copied checked weighted-vruntime retry arithmetic

Original Linux `sum_w_vruntime_add_paranoid` arithmetic projected onto
explicit private copied values and an ordered list of 0..8 supplied rows.
The local original C adapter represents only the supplied row order, not an
actual RB tree or queue traversal. No real scheduler/task/queue/memory,
privilege, atomic, hardware, kernel panic or deployment is implemented.

Input 184 LE bytes: weighted sum bits, total weight, zero-vruntime, initial
shift 0..10, new entity vruntime/raw weight, supplied existing count 0..8,
eight (vruntime, raw weight) pairs. On original checked multiply/add
overflow, increment shift and recompute all supplied existing rows with the
original non-paranoid modular product and signed addition. The native
adapter refuses the original BUG_ON shift limit or signed overflow during
recompute before output; no actual failure action occurs. Result 40 LE
bytes: new copied sum, weight, shift, retry count, count of copied warning
predicate occurrences (not real warning emission).

Replay:
```sh
python3 tests/test_linux_sched_vruntime_paranoid_values_lp64_v1_native.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/vruntime-paranoid --original /path/fair
```

4,106 accepted original C O0/O2/UBSan vs HIA/model; every retry count 0..10
covered, 2,654 retries total, 4,101 original-domain/limit and 70 shape
refusals, four compiled mutants, exact cold object match. No actual
scheduler integration or production change.
