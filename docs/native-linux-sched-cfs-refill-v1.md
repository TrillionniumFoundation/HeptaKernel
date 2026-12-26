# Native copied CFS quota refill arithmetic

Pure ordinary userspace projection of pinned `__refill_cfs_bandwidth_runtime`
and `sched_cfs_bandwidth_slice`. No actual quota, group, lock, runtime
configuration, timer, clock, task or scheduler state is read or changed.

Input exactly 56 LE bytes: copied quota, runtime, burst, runtime snapshot,
burst time, signed 32-bit burst counter represented by its zero-extended bit
pattern, supplied unsigned 32-bit slice microseconds. The first five words
retain original unsigned wrap, RUNTIME_INF bypass, signed modular delta
comparison and unsigned quota/burst cap. A burst counter increment at INT_MAX
is refused (original signed C overflow is undefined); width refusals preserve
output. All other counter bit patterns retain C integer semantics. Output
40 LE bytes: runtime, snapshot, burst time, counter bit pattern, nanosecond
slice. The slice is a supplied scalar conversion, not a sysctl access.

Replay:
```sh
python3 tests/test_linux_sched_cfs_refill_values_lp64_v1_native.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/cfs-refill --fair-original /path/fair --lag-original /path/lag
```
12,962 accepted original C O0/O2/UBSan/HIA/independent model comparisons;
864 unlimited, 5,342 positive burst, 416 domain refusals and 70 shape
refusals, five compiled mutations; cold object byte-identical.
No production acceptance is claimed.
