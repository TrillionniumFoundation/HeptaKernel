# Copied EEVDF reweight numeric helper chain

Six qualified ordinary native HIA providers (average, entity lag, modular
comparison, rescale ratios, load update and weighted sum) are linked into
one ELF and invoked in the original copied numerical reweight order.
The exact original Linux `reweight_eevdf` body and numerical helpers are
compiled together in a local C oracle. Actual enqueue/dequeue RB operations
are deliberately excluded: local fixtures represent only the original
non-paranoid numeric weighted sum subtraction/addition and count intent.
The host test orchestration performs explicit relative-field conversions
on copied values and checks all final copied fields against independent
Python and original C; no real task, queue, kernel memory, scheduler,
hardware, or privilege operation occurs.

The current entity status is explicitly copied (absent/other off/other on/
self); max slice and HZ are explicit. Original equal-weight early exit,
off-queue behavior, relative deadline and current protection logic, original
signed arithmetic refusal, and original sum/inverse-weight arithmetic
are retained.

Replay:
```sh
python3 tests/test_linux_sched_reweight_eevdf_chain_lp64_v1_native.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/reweight-eevdf --fair-original /path/fair --pelt-original /path/pelt --lag-original /path/lag
```

4,872 accepted original C O0/O2/UBSan across four HZ profiles vs actual native
and independent model, 3,701 changed, 1,446 copied numeric dequeue/add pairs;
2,784 rescale/531 average/7 add/1 lag/2 width domain refusals. Three compiled
linked mutations and seven missing/wrong provider controls detected, exact
cold shared ELF match. This does not validate actual reweight scheduling,
RB operations, concurrent state, or production adoption.
