# Ordinary typed copied deadline bandwidth overflow comparison
 
The original `__dl_overflow` function, `cap_scale` and fixed-point macros
at Linux pin `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d` are source-locked.
Typed export `native_linux_sched_dl_bw_overflow_scalar_lp64_v1
(u64,u64,u64,u64,u64)->u64` receives only supplied bandwidth, capacity,
total, old and new values. It returns the original unsigned numeric
comparison, preserving the unlimited u64 sentinel, wrapped product before
right shift, wrapped subtraction/addition, and strict threshold. No actual
scheduler admission, policy update, lock, task, CPU or state access.
 
8,840 three-way comparisons across original C O0/O2/O1+UBSan, independent
Python model and two ordinary native builds. Includes 72 unlimited
inputs, 8,464 wrapped product inputs, 4,151 subtraction underflow inputs
(overlapping counts); output 383 false/8,457 true. Five compiled semantic
mutations detected. Cold native object and shared image identities match,
fixture-only agrees with full-source receipt except provenance. No original
kernel replacement or live execution.
 
```
python3 tests/test_linux_sched_dl_bw_overflow_scalar_lp64_v1_native.py \
  --compiler /qualified/disjoint/compiler --build /new/isolated/directory \
  --fair-original /retained/fair --deadline-original /retained/deadline
```
