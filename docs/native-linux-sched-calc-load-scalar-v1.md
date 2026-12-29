# Ordinary typed scalar calc_load provider
 
Canonical LP64 scalar ABI for independently linked ordinary user-mode value
candidates. Export `native_linux_sched_calc_load_scalar_lp64_v1(u64,u64,u64)
-> u64`, arguments load, exponent, active. No buffer or hidden state.
The function body is **exactly** extracted from the previously qualified
`calc_load_value` within `linux_sched_loadavg_values_lp64_v1.hepta`,
with only the name changed. The test checks that byte equality, the existing
buffer candidate source and object identities, and the original Linux
source lock. All u64 bit patterns accepted; unsigned modulo arithmetic
and original directed rounding preserved.
 
Source SHA-256:
`2b12ee23b565fa538c3605c8701beadd54c9f4f71658cc925b74634afdbe1160`.
Native object SHA-256:
`bcedaaa63f33f96f1c3545f254c1f63b7723057836bb6dd3d422b1af69994f98`
with the qualified compiler identity in the receipt. The ET_REL export is
self-contained with zero relocations and no unresolved symbols. A separate
ordinary C consumer object has the actual unresolved typed export;
missing provider is rejected by linker, exact provider links and runs.
 
10,936 rows compare original C at O0/O2/O1+UBSan, independent integer model,
old native buffer ABI index 2, direct typed ABI and two actual linked
consumer builds. Three changed compiled typed providers are detected.
Both cold objects and both linked shared images are identical; fixture-only
replay agrees except provenance. No actual scheduler, I/O, or device
operations; no production or default path adoption.
 
```
python3 tests/test_linux_sched_calc_load_scalar_lp64_v1_native.py \
  --compiler /qualified/disjoint/compiler --build /new/isolated/directory \
  --original /retained/loadavg
```
