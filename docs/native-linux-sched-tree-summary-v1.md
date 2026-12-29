# Native copied Linux EEVDF subtree value summaries

This isolated ordinary userspace projection implements the arithmetic of original
`min_vruntime_update`, three child summary updates, `cfs_rq_min_slice` and
`cfs_rq_max_slice` on explicit copied scalar values. No actual RB tree operation,
real queue or scheduler, kernel memory, hardware access or deployment is included.

Input is exactly 136 little-endian bytes, 17 u64 words: own vruntime, own slice,
old min-vruntime/min-slice/max-slice, left-present and its three summaries,
right-present and its three summaries, exit flag (ignored by the original
calculation), root-present, current status (0 absent, 1 present but off queue,
2 present on queue), current slice. All boolean flags must be 0/1; current must
be 0..2. Wrong shape or flags returns -EINVAL before writing output. Output is
48 LE bytes: new min-vruntime, min-slice, max-slice, boolean unchanged,
copied root/current minimum and maximum slice. An absent root/current yields
the original empty sentinels (UINT64_MAX, 0). Vruntime uses modular signed
difference in the original right-then-left order, including the INT64_MIN
comparison edge. Slice comparisons are unsigned.

Replay:

```sh
python3 tests/test_linux_sched_tree_summary_values_lp64_v1_native.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/tree-summary --original /path/to/pinned-fair-original
```

9,280 cases compared against exact original pinned C O0/O2/UBSan and independent
mathematical model, 2,444 unchanged; ten invalid flag and 70 shape refusals,
five compiled mutation controls, cold identical native ELF object. This verifies
only copied numeric summaries; it does not verify actual node insertion/removal,
rotation callbacks, concurrency, task accounting, or production scheduler adoption.
