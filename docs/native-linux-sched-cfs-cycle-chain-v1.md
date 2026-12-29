# Linked copied CFS numeric cycle

Five qualified ordinary HIA value providers are linked in one shared ELF:
refill, amount assignment, debit/account, slack return, and conditional
timer-intent projection. The explicit local sequence is a copied-data test
cycle, not the real Linux scheduler's event ordering. Each provider consumes
the preceding numeric output; the supplied test callback returns its input
flag and has no other effect. Subsequent slack calculations consume copied
pool/remaining values and supplied timer status. Original C bodies are
compiled together on local copied structures with no-action test adapters.
No actual timer, clock, lock, group, quota configuration, task, scheduling,
hardware or privilege operations occur.

The original pinned complete functions and previous provider source/object
receipts are verified. Every intermediate copied value and final intent is
compared against original C O0/O2/UBSan and independent Python model. If any
stage refuses its input, only disposable local intermediate values existed.

Replay:
```sh
python3 tests/test_linux_sched_cfs_cycle_chain_lp64_v1_native.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/cfs-cycle --fair-original /path/fair --lag-original /path/lag
```

8,193 accepted complete numeric cycles, 4,004 return intents and 611 resulting
test-only timer intents; distinct domain/refill/assign/account/return
refusals; five compiled linked mutations and six provider omission/identity
controls; exact cold ELF match. No runtime scheduler or production adoption.
