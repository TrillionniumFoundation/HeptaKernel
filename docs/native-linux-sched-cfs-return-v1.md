# Native copied CFS slack-return values

Ordinary userspace value projection of pinned CFS
`__return_cfs_rq_runtime` and `return_cfs_rq_runtime`, with explicitly
supplied copied scalars and numeric timer intent. No actual lock, scheduler,
timer, sysctl, cgroup, queue or privilege operation is implemented. The
test-side original C adapter substitutes a no-action local lock and a local
timer-intent counter.

Input 64 LE bytes: copied quota, pool, signed remaining bit pattern,
supplied unsigned 32-bit slice microseconds, bandwidth-used/enabled flags,
unsigned 32-bit queued count, explicit nonempty flag. Flags require 0/1.
Output 32 LE bytes: new copied remaining, pool, slack amount and intent.
The original threshold 1 ms, modulo preliminary computation, unlimited
behavior, pool wrap, and strict greater-than slice test are preserved.

UBSan identified an original-C signed final subtraction overflow for
negative remaining with wrap-induced positive slack. The native adapter
refuses this domain before any output, rather than silently emulating
undefined behavior or broadening the original acceptance domain. Inactive
and nonpositive-slack paths retain untouched values.

Replay:
```sh
python3 tests/test_linux_sched_cfs_return_values_lp64_v1_native.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/cfs-return --fair-original /path/fair --lag-original /path/lag
```

12,161 original C O0/O2/UBSan/HIA/model accepted cases, 547 positive slack,
114 copied timer intent, 133 domain and 70 shape refusals, six compiled
mutants, byte-identical cold object. No actual scheduler operation or
production switch.
