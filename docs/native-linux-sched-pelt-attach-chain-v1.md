# Copied PELT attach/detach coefficients and typed sum chain

Original Linux `attach_entity_load_avg` and `detach_entity_load_avg`
numeric arithmetic projected to private copied fields. Actual linked HIA
coefficient and qualified typed sum-floor providers perform copied load and
detach util/runnable deltas. The original complete C bodies and numerical
helpers run on local structs, with no-action utility-change and trace
adapters. No real attach/detach, task, cgroup, scheduler, memory atomic,
hardware or privilege operation is executed.

Coefficient ABI 80 LE bytes: mode, copied parent period (0..1023), raw entity
weight, entity load/util/runnable averages, existing load/util/runnable sums,
parent signed propagation sum. Output 56 LE bytes: projected entity
load/util/runnable sums, load avg/sum deltas, propagation delta and updated
copied signed propagation sum. Attach retains original typed sum rebuilding
including original u32 utility narrowing and u32 narrowed div_u64 divisor;
full nonzero weight with narrowed zero divisor refuses when division is
required. Detach preserves original entity sums. Signed propagation addition
overflow refuses before writes, and the copied C adapter's direct parent util
and runnable unsigned additions retain their widths. Original sign-compare
warning is suppressed only for compiling the exact source; no arithmetic
is changed.

Replay:
```sh
python3 tests/test_linux_sched_pelt_attach_chain_lp64_v1_native.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/pelt-attach --fair-original /path/fair --pelt-original /path/pelt
```
Fair source additionally includes exact pinned compiler_types.h.
5,345 original C O0/O2/UBSan vs actual native and model accepted cases,
2,287 attach/3,058 detach, 2,854 coefficient domain and one width refusal,
70 shape refusals, two compiled linked mutants (including divisor width),
three missing/wrong providers, identical cold ELF. No live scheduler or
production adoption.
