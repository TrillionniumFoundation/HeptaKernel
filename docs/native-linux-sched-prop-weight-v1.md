# Native copied proportional weight sequence

Ordinary userspace value projection of original Linux `__calc_prop_weight`.
The input explicitly supplies all 0..8 copied scalar levels. This is a bounded
ordered numeric sequence, not actual task/hierarchy traversal or scheduler
reweighting. The original C oracle uses a local sentinel for the copied
parent-present flag.

Input 208 LE bytes: initial proportional weight, count 0..8, eight triples
(entity raw weight, queue raw weight, parent-present flag). All used flags
must be 0/1; the copied queue denominator must be nonzero when parent-present.
All used triples are validated before any output write, including late
invalid levels. Unused triples are ignored. Output 72 LE bytes: final weight
then eight cumulative weights (unused positions zero). Original unsigned
product modulo, denominator selection (NICE_0_LOAD for parent absent),
unsigned quotient and MIN_SHARES=2 floor preserved.

Replay:
```sh
python3 tests/test_linux_sched_prop_weight_values_lp64_v1_native.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/prop-weight --original /path/fair
```
8,192 accepted sequences/32,835 accepted level values; 17 domain refusals
including every late invalid node location, 70 shape refusals, four compiled
mutants and exact cold HIA objects. Original C O0/O2/UBSan and independent
model agree. No real hierarchy, task, cgroup, memory or deployment operation.
