# Ordinary typed copied NUMA imbalance adjustment
 
The source-locked original Linux `adjust_numa_imbalance` and
`NUMA_IMBALANCE_MIN` (pin
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`) use copied signed int
arguments only. Typed userspace export
`native_linux_sched_adjust_numa_imbalance_scalar_lp64_v1(u32,u32,u32)->u64`
accepts original signed-int bit patterns (imbalance, supplied destination
running value, supplied threshold) and returns original signed LP64
`long` bit pattern. All u32 bit patterns accepted. Signed strict comparisons,
branch precedence, and sign extension preserved. No actual NUMA topology,
scheduler or move operation.
 
9,192 comparisons across exact original C O0/O2/O1+UBSan, independent Python
model and two actual native builds; 2,209 negative result cases. Four
compiled semantic mutants detected. Object zero relocations, no unresolved
symbols, cold objects and linked shared images identical. Fixture-only
matches full-source receipt except provenance. No original kernel
replacement or live execution.
 
```
python3 tests/test_linux_sched_adjust_numa_imbalance_scalar_lp64_v1_native.py \
  --compiler /qualified/disjoint/compiler --build /new/isolated/directory \
  --original /retained/fair
```
