# Ordinary copied fair/RT RR interval values
 
The isolated userspace HIA candidate projects the exact original
`get_rr_interval_fair`, `get_rr_interval_rt` and `NS_TO_JIFFIES` semantics
from Linux pin `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. It consumes
five LE u64 words: supplied slice, supplied queue weight, copied u32 policy,
copied signed int quantum bit pattern in a u32 word, and supplied HZ profile.
The original four configured HZ values (100, 250, 300, 1000) are the only
accepted profiles. Returns two u64 zero-extended u32 interval values, with
unsigned long division `slice / (1000000000 / HZ)` followed by the original
u32 narrowing and zero for an idle fair projection. The RT projection is
supplied quantum bits only for SCHED_RR=2. Invalid widths, mode or buffer
length return -22 (u64 encoding), no output writes. No real clock, CPU or
scheduler is read, queried, updated or replaced.
 
Exact original C bodies and macro sources are pinned; three C optimization/
sanitizer profiles per HZ (12 C builds) and a separate Python model agree
with actual qualified native HIA across 6,976 copied rows. Includes HZ=300
floor order, >u32 quotient wrap and signed quantum bit patterns. 35
shape and 13 domain refusals preserve guards; 5 compiled semantic mutations
detected. Cold objects equal and independent fixture-only receipt matches
except provenance. No live scheduler calls, no production path change.
 
```
python3 tests/test_linux_sched_rr_interval_lp64_v1_native.py \
  --compiler /qualified/disjoint/compiler --build /new/isolated/directory \
  --fair-original /retained/fair --rt-original /retained/rt \
  --priority-original /retained/priority --lag-original /retained/lag
```
