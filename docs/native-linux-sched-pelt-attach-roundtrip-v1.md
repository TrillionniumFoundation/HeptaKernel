# Copied PELT attach then detach numeric roundtrip

The actual linked native copied attach/detach coefficient and typed sum
providers run the supplied attach operation, then detach the actual copied
resulting entity and parent values. The complete original C attach/detach
functions execute both operations through local copied structs. No actual
task attachment, detach, list, kernel memory, scheduler, atomic, privilege,
hardware or production operation occurs.

The test deliberately does **not** assume roundtrip inversion. On the full
accepted copied sample, parent propagation sum is restored in 4,518/4,518
cases; all six original copied parent average/sum fields are identical only
in 85/4,518. This is the observed behavior of arbitrary supplied copied
scalars, including floor/wrap boundaries, not a real kernel regression rate,
physical state result or invariant for all reachable states. The copied
propagate flag is intentionally not included in the six-field identity count.
Both intermediate and final copies match original C O0/O2/UBSan and the
independent mathematical model.

Replay:
```sh
python3 tests/test_linux_sched_pelt_attach_roundtrip_lp64_v1_native.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/pelt-attach-roundtrip --fair-original /path/fair --pelt-original /path/pelt
```
Fair folder additionally supplies exact pinned compiler_types.h.
3,677 first coefficient, one first width and one mode refusal; two compiled
linked mutants, three missing/wrong providers, exact cold ELF match.
No live scheduler or production adoption.
