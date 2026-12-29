# Copied PELT reweight numeric chain

Ordinary native HIA copied coefficient projection of original Linux
`reweight_entity`, `enqueue_load_avg`, and `dequeue_load_avg`. Actual
native scalar load-update and typed PELT sum-floor providers are linked and
called in the original local order: optional copied parent-weight subtraction,
dequeue copied average, copied entity weight set, enqueue copied new average,
optional copied parent-weight addition. The original complete C body is
compiled on local copied structures. No actual task or scheduler mutation,
kernel memory, atomic or cgroup action occurs.

Coefficient ABI 40 LE input bytes: old/new raw weight, copied avg/sum,
period contribution 0..1023. Output 40 LE bytes: changed, new avg, original
dequeue avg/sum delta bit patterns, new weighted sum. Original unsigned
modular weighted products, scale-down floor and zero weight, old==new
early return, and quotient by PELT divider are preserved. The linked model
also verifies copied input width and on-rq conditional behavior. The native
load provider preserves the original inverse-weight invalidation.

Replay:
```sh
python3 tests/test_linux_sched_pelt_reweight_chain_lp64_v1_native.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/pelt-reweight --fair-original /path/fair --pelt-original /path/pelt
```
Fair folder additionally includes exact pinned compiler_types.h.
8,193 original C O0/O2/UBSan/HIA/model accepted chains, 6,145 changed,
4,139 copied on-rq, three domain and 70 shape refusals, three compiled linked
mutations and four missing/wrong providers; identical cold ELF. No production adoption.
