# Ordinary canonical typed PELT decay scalar
 
The previous PELT segments and accumulate candidates carry byte-identical
`segment_decay` and `decay_factor` functions, and the original buffer
decay carries the same coefficient function. This new typed user-mode
provider `native_linux_sched_pelt_decay_scalar_v1(u64,u64)->u64`
is an exact extraction of those bytes apart from the exported function
name. No actual scheduler state, timer, kernel or hardware access.
 
The original Linux pinned `decay_load` C and table source lock are reused.
Exact historical 30,395-row corpus vs original C O0/O2 plus UBSan,
independent integer model, prior native buffer and both actual native
scalar and linked typed consumer builds. Historical transcript exactly
`fd4e36ac6ea18077f9b5c62f47a25a9ff88c2b93cd7d3ac428d2942182960e2b`;
this is repeat evidence, **not** 30,395 new unique cases. Missing provider
rejects link; four compiled arithmetic mutations detected. ET_REL has
zero relocations or unresolved symbols. Cold objects and shared images
match; fixture-only receipt differs only by provenance. All previous
candidate sources and receipts remain unchanged. No production adoption,
original replacement or live execution.
 
```
python3 tests/test_linux_sched_pelt_decay_scalar_v1_native.py \
  --compiler /qualified/disjoint/compiler --build /new/isolated/directory \
  --original /retained/pelt
```
