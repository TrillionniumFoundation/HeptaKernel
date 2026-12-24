# Linked copied EEVDF average, placement and optional zero rebase values

The actual qualified ordinary native average and fair-delta providers feed
the qualified native placement projection. A new ordinary native
`update_zero_vruntime` arithmetic leaf independently verifies the first
copied average rebase and conditionally applies the actual second rebase
delta output. Four providers are linked in one ordinary shared ELF.
The exact complete original Linux `avg_vruntime`, `place_entity` and
`update_zero_vruntime` functions are compiled together on local copied
structs, with a local trace wrapper around the original numeric update.
No real enqueue, task, runqueue, memory, scheduler, hardware or privilege
action occurs.

New rebase leaf ABI input 32 LE bytes: weighted sum bit pattern, copied
weight sum, zero-vruntime, signed delta bits. Output 16 LE bytes: updated
weighted sum and zero-vruntime, original u64 modulo product/sub/add.
This function changes only user-owned output bytes, not actual Linux state.
Source fixture is the already locked vruntime-average.c and original
place fixture, both verified in the test.

Replay:
```sh
python3 tests/test_linux_sched_entity_place_rebase_chain_lp64_v1_native.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/placement-rebase --fair-original /path/fair --pelt-original /path/pelt
```

5,773 accepted original C O0/O2/UBSan/HIA/model copied numeric chains,
130 second-rebase cases, 1,214 avg /1,208 placement/one fair/one slice
domain refusals, 70 shape refusals, four compiled linked mutations,
five missing/wrong providers, exact cold ELF match. No actual rebase,
scheduler or production switch is claimed.
