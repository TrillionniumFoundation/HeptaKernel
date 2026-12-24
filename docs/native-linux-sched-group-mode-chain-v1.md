# Copied group share coefficient and linked value chain

Ordinary HIA computes coefficient projections for the five original Linux group
share modes (UP/SMP/concurrent/max/tasks). No actual cgroup operation or static
call mode selection is implemented, and no hardware or system CPU information
is obtained. The copied count explicitly supplied by the caller is floored at
one, representing only the value used by the original computation, not
`tg_cpus`'s real topology/ownership-dependent reads. The full C mode bodies,
`tg_tasks`, the original share function and exact nice/scale table are locked.
The C adapter supplies all local values, and a local wrapper captures actual
original share-function parameters.

The mode ABI receives 40 LE bytes: mode 0..4, shares, copied runnable average,
copied count, supplied max-mode cap. Nonnegative representability in signed
long and task/count in nonnegative signed int (before flooring) are required;
multiply overflow rejects before writes. The 48-byte result contains task
count, floored supplied count, mode multiplier, effective shares, cap and
direct-UP flag. Mode and count guards are intentionally strict copied-domain
constraints, not kernel-wide input semantics.

The linked chain actually calls prequalified nice(-20), load scale, new HIA
mode and share functions in one ordinary ELF; direct-UP bypasses the share
leaf. The scale output supplies the exact max-mode cap.

Replay:

```sh
python3 tests/test_linux_sched_group_mode_chain_lp64_v1_native.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/group-mode --nice-original /path/nice --fair-original /path/fair --lag-original /path/lag
```

4,336 original C O0/O2/UBSan/HIA/model accepted comparisons across all five
modes; 667 mode and 4,450 share-domain refusals, 70 shape refusals, three
compiled linked mutants, five missing/wrong provider controls, identical cold
ELF. No actual scheduling, cgroup state, topology, privileges, or deployment.
