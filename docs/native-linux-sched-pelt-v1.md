# Native Linux scheduler PELT decay V1

The locked Linux 7.3.4 `kernel/sched/pelt.c:decay_load`, generated `sched-pelt.h`, and `include/linux/math64.h:mul_u64_u32_shr` int128 lane supply the original C oracle. Full original Git blob identities are independently verified during the Dot run; exact function excerpts and the full generated table header are hash-pinned as fixtures. The C loader substitutes only userspace types and annotations.

`native_linux_sched_pelt_decay_v1` accepts exactly 16 input bytes (u64 value, u64 elapsed periods, LE) and 8 output bytes (u64 decay, LE), disjoint ordinary x86-64 userspace ABI. Return 0 for every valid shape, even when periods exceeds 2016 and original C returns zero; -EINVAL for wrong shape with output intact (adapter rule, not original kernel return). For elapsed 0 the first inverse coefficient is 0xffffffff, *not* exact 2^32. The input value is shifted by elapsed/32 and exact multiply-shift by 32 uses two 32-bit halves instead of int128. Both products fit unsigned 64-bit; the sum equals the floor of the complete multiply shifted by 32, so carries are preserved. The pre-bound ensures the first shift is never 64 or more.

Replay:
```sh
python3 tests/test_linux_sched_pelt_decay_v1_native.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/sched-pelt-replay
```
Optional `--original /path/to/three/source/files` checks full upstream hashes/extraction (pelt.c, math64.h, sched-pelt.h). Real ordinary native x86-64 object equality, original GCC O0/O2 and independent Python integer model, all elapsed 0–2019 with 13 boundary values, extra wide elapsed and seeded random inputs, guard/shape checks, four compiled mutation controls. No actual task PELT state, runqueue, default scheduling, hardware, or production integration is modified or claimed.
