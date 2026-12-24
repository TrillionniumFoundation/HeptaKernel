# Linked copied CFS refill and bounded ordered amount chain

Ordinary host-side composition on explicit copied quota/burst/pool/counter
scalars and 0..7 supplied remaining-runtime values. Two prequalified native
HIA objects in a single ordinary shared ELF calculate refill and slice
conversion, then feed actual resulting pool and slice to successive amount
projections. The copied pool and idle results of each invocation become
inputs to the next. This is an explicit local numeric sequence, not the
kernel's distribution order or a real allocation. No timer, clock, lock,
task, cgroup, scheduler, hardware or privilege is accessed or changed.

The exact original C refill, slice conversion and assignment bodies are
linked in one copied-struct oracle, with an intent-only local start stub.
Both provider source/object identities must match the previously committed
receipts. All copied outputs and per-step flags compare against an independent
mathematical model and original C O0/O2/UBSan. On a domain refusal no final
result is emitted; prior temporary output is only local copied data.

Replay:
```sh
python3 tests/test_linux_sched_cfs_budget_chain_lp64_v1_native.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/cfs-budget --fair-original /path/fair --lag-original /path/lag
```

8,193 accepted sequences, 28,956 accepted amount outputs, 4,399 copied pool
depletions, four independent domain/stage refusals, two compiled linked
mutants, three missing/wrong provider controls, exact cold ELF match.
No production switch or actual scheduler integration.
