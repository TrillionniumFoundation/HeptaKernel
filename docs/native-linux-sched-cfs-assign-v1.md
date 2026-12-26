# Native copied CFS assignment value projection

Ordinary userspace numeric projection of original Linux
`__assign_cfs_rq_runtime` on copied values only. The original start-bandwidth
call is represented by a numeric intent; the test adapter records intent
without scheduling any timer. No actual lock, cgroup, quota, clock,
scheduler, task or privilege operation is implemented.

Input exactly 40 LE bytes: copied quota, pool runtime, signed remaining
runtime bit pattern, target runtime, u8 idle bit pattern. Require signed
remaining runtime <= 0 (original documented assumption) and idle 0..255.
Output exactly 56 LE bytes: requested amount, assigned amount, new copied
pool, signed remaining bit pattern, idle, start intent and signed-positive
result. Unsigned modulo target minus remaining and amount addition, original
unlimited bypass, zero-pool behavior and idle reset even on zero amount in
a nonempty pool are preserved. Shape/domain rejections preserve output.

Replay:

```sh
python3 tests/test_linux_sched_cfs_assign_values_lp64_v1_native.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/cfs-assign --fair-original /path/fair --lag-original /path/lag
```

12,308 accepted exact original C O0/O2/UBSan vs native HIA and independent
model, 7,640 start intents, 4,751 positive remaining, 5,488 domain and
70 shape refusals, five compiled mutations; two cold object bytes identical.
No runtime quota or production adoption is claimed.
