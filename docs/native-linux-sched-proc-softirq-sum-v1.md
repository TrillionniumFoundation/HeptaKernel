# Independent supplied ten-category count statistics
 
Only the original arithmetic statements `per_softirq_sums[j] += softirq_stat`
and `sum_softirq += softirq_stat` from Linux `fs/proc/stat.c` are projected
with the exact original enum from `include/linux/interrupt.h`, at pin
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. No actual interrupt, IRQ
handling, signaling, CPU enumeration, counter reading, /proc, kernel or
process operation. This is completely supplied numeric arithmetic.
 
Input 41 LE u64 words: count 0–4 followed by four groups of ten supplied
u32 count values encoded in u64. Unused trailing groups ignored. Output
11 u64 words: full sum followed by 10 per-category sums with original u32
modulo width (not the same as summing wrapped column totals). All active
values/shape/count are validated before output; errors return encoded
-22 with no writes.
 
4,152 valid rows compare exact original C addition statements at
O0/O2/O1+UBSan, independent Python and two actual native HIA builds.
2,450 wrapped-column rows, one-hot lane cases and ignored trailing
samples. 8 count/width and 35 shape refusals preserve guards; four
compiled semantic mutations detected. Cold objects/shared images
match, fixture-only receipt equals full source except provenance.
Zero actual kernel function replacement or interrupt execution.
 
```
python3 tests/test_linux_sched_proc_softirq_sum_lp64_v1_native.py \
  --compiler /qualified/disjoint/compiler --build /new/isolated/directory \
  --original /retained/proc-stat
```
