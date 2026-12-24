# Native Linux LP64 copied group-share value arithmetic

This isolated ordinary userspace projection ports `__calc_smp_shares` on
supplied nonnegative copied scalars. It does not read a task, cgroup, CPU
topology, actual atomic value, scheduler, privileges or hardware. The source's
atomic load is represented only by the explicitly supplied copied total.

Input exactly 48 little-endian bytes: raw scaled load, average load, total
group load average, contribution, supplied shares, supplied cap. Require the
latter five words to lie in the nonnegative signed long domain, contribution
at most total, adjusted weight and shares-times-load representable in signed
long. Otherwise reject before writing output; no C oracle is invoked for
inputs outside this scope. Original scaled-down load floor, zero divisor
case, truncating ratio and clamp's high-first precedence are retained,
including cap below MIN_SHARES. Output exactly 24 LE bytes: selected load,
adjusted group total, final share value.

Replay:
```sh
python3 tests/test_linux_sched_group_share_values_lp64_v1_native.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/group-share --fair-original /path/fair --lag-original /path/lag
```

11,323 accepted original C O0/O2/UBSan vs native and independent model,
1,260 cap below minimum, 70 zero weight, 15,094 invalid copied-domain cases
and 70 shape refusals, five compiled mutant controls, matching cold native
objects. The original C function body, scale, shift and clamp semantics
are independently locked. No actual scheduling or production adoption.
