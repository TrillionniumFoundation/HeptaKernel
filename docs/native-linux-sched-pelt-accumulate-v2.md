# Ordinary copied PELT accumulate V2 canonical typed math reconciliation
 
The historical copied `accumulate_sum` LP64 candidate duplicated a segment
function and the decay/table bodies. V2 removes these internal bodies
from its own source and actually imports the canonical typed segment
and decay providers (4 direct PLT32 references, plus 2 transitive
segment→decay references). Previous V1 source, original source locks,
tests and receipts are unchanged. This is copied arithmetic only,
not an actual PELT state, runqueue, scheduler or clock operation.
 
The existing caller domain guard and readbuf/mutbuf ABI remain unchanged.
Bounded segment arguments (1024 − period contribution, u10 remainder)
are converted to original u32 typed inputs, u32 result widened; original
three decay values and modulo sum operations retain their copied widths.
 
Exact historical 49,152 valid rows, 236 domain and 70 shape refusals
replayed through actual original C O0/O2/O1+UBSan, independent Python
and both prior V1 and new V2 cold linked native images. The historical
transcript `323afd877a52bdc79cd439a9889b94b7ca1089ca1b8fdf792dd19c3016ef183d`
is exact. These are repeated cases, not new unique original samples.
Four compiled mutations detected, missing either dependency rejects link,
wrong typed width rejects compile, wrong same-name provider identity
rejected. Cold objects/shared images identical, fixture-only receipt
agrees except provenance. Zero actual original kernel replacements.
 
```
python3 tests/test_linux_sched_pelt_accumulate_values_lp64_v2_native.py \
  --compiler /qualified/disjoint/compiler --build /new/isolated/directory \
  --pelt-original /retained/pelt --fair-original /retained/fair
```
