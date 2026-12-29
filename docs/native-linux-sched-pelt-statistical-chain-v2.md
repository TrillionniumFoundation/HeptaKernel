# Ordinary copied PELT statistical sum-to-average V2 integration evidence
 
This is a test-only composition of the already qualified V2
`accumulate_sum` and `___update_load_avg` copied arithmetic ABIs. The
host passes the actual output sum words into the actual next average ABI,
using a supplied independent averaging weight. No actual kernel state or
clock is read or changed. This is not a new original kernel entry point
or a claim of an internally direct HIA buffer-to-buffer call. Inside each
V2 object the canonical arithmetic imports are real typed HIA relocations.
 
Both old V1 objects, both V2 objects, and the shared decay, segments and
#442 div_u64 providers link in one ordinary shared image. Source/object
identities are checked against the exact historical receipts. Two fresh
cold object sets and linked images byte-identical. Missing any of the
three arithmetic dependencies rejects linking; same-name mutated
division provider fails identity and actual chain math.
 
12,292 supplied rows: 12,288 C-defined original C
`accumulate_sum`→`___update_load_avg` numeric calls on a disposable local
structure (O0/O2/O1+UBSan), independent Python, two V1 and two V2 native
chains agree. Four domain refusals before original C. Includes all 1024
period residues, wrap, inactive case and independent weight extremes.
Historical overlap explicit, no claim of new unique original cases.
Fixture-only replay equals full-source receipt except provenance.
No actual original kernel replacement or live scheduling.
 
```
python3 tests/test_linux_sched_pelt_statistical_chain_v2_native.py \
  --compiler /qualified/disjoint/compiler --build /new/isolated/directory \
  --pelt-original /retained/pelt --fair-original /retained/fair
```
