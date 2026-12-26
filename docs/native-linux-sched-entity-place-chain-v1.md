# Copied EEVDF entity placement value chain

Original Linux `place_entity` numeric arithmetic on explicitly copied
average, backlog count, feature flags, relative fields, weights and slice.
The actual native fair-delta provider computes the selected slice's virtual
duration and feeds the placement native HIA provider. The zero-vruntime
update is represented only by a numeric intent/delta (not a real rebase).
The original C oracle runs the complete pinned function with local copied
averages and zero-rebase intent stub, never an actual enqueue, task,
kernel memory, scheduler, atomic, hardware, or privilege operation.

Placement ABI 104 LE bytes: copied avg, u32 queued count, flags bit 0 initial
bit 1 queued, features bit 0 lag bit 1 relative-deadline bit 2 initial half
slice, signed previous lag bits, relative deadline bits, rel flag, supplied
virtual slice, copied base load, current status 0 absent/1 off/2 on,
copied current raw weight, copied entity raw weight, shift 0..10.
Output 64 LE bytes: copied vruntime/deadline/rel flag, effective lag,
zero-rebase intent/delta, queued-after and effective virtual slice.
Signed original multiply/add/negation undefined domains are rejected before
writing. Original unsigned queued decrement wrap, zero-load fallback,
heavy-entity strict greater-than, shift floor, relative restore precedence,
initial half slice, and deadline/vruntime modulo retained.

Replay:
```sh
python3 tests/test_linux_sched_entity_place_chain_lp64_v1_native.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/entity-place --fair-original /path/fair --pelt-original /path/pelt
```

6,418 accepted original C O0/O2/UBSan/HIA/model cases, 122 zero-rebase
intents, 1,614 relative restores, 1,779 placement, one fair and one slice
domain refusal, 70 shape refusals, two compiled linked mutants (including
strict heavy-entity equality), three missing/wrong providers, identical cold
ELF. No real placement/rebase or production adoption.
