# Ordinary copied PELT average V2 canonical quotient reconciliation
 
The original copied `___update_load_avg` and `get_pelt_divider` numeric
projection now uses the exact existing #442 canonical typed div_u64
provider for the two original u64 divisions (2 genuine PLT32 references);
the utilization division is the separate original checked u32/u32 numeric
division, widened only for the copied output. The V2 source removes the
previous internal generic long-division loop. All V1 source/receipt and
original source locks remain unchanged. No actual kernel state or PELT
object, task, clock or scheduler operation.
 
Exact historical 16,384 valid copied comparison rows plus 16 width and
70 shape refusals run through original C O0/O2/O1+UBSan, independent
integer model, prior V1 and both V2 cold linked HIA images. Historical
transcript `4fe92dd75fab0bdf2ebbb84170538c2970ddd953e888bfcdbcd39d54fa591048`
is exact; repeated corpus, not new unique samples. Five actual compiled
semantic mutants detected, missing provider rejects link, wrong typed
width rejects compile, same-name wrong provider identity rejected.
Both cold objects and shared images match, fixture-only receipt agrees
except provenance. No actual original kernel replacement.
 
```
python3 tests/test_linux_sched_pelt_average_lp64_v2_native.py \
  --compiler /qualified/disjoint/compiler --build /new/isolated/directory \
  --pelt-original /retained/pelt --fair-original /retained/fair
```
