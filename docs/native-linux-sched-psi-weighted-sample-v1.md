# Ordinary supplied weighted statistic reduction
 
This candidate projects only the original weighted summation statements and
normalizing division **expression** within Linux PSI `collect_percpu_times`
at pin `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. It implements no CPU
enumeration, actual CPU time reading, actual PSI, nonidle derivation, clock,
scheduler, process, or group-total update/publication. The numbers are
provided by the caller, one bounded statistical lane of up to eight pairs.
 
Input 17 LE u64 words: count 0–8, then eight (supplied u32 sample,
supplied u32 weight) pairs. Unused trailing pairs are ignored. Three
output words: wrapped weighted sum, weight sum, normalized quotient.
Normalization preserves original `div_u64(deltas, max(nonidle_total,1UL))`:
u32 divisor narrowing, zero total mapped to 1, nonzero total with low-u32
zero refused before output (original division UB). C oracle uses the
source-locked original statements and expression with a typed
single-evaluation max shim for the two unsigned-long operands.
 
4,682 rows, 4,645 C-defined comparisons (original C O0/O2/O1+UBSan,
independent Python, two actual HIA builds), 37 domain refusals, 35 shape
refusals. Overlapping valid counts: 2,904 narrowed nonzero denominators,
1,889 wrapped weighted sums, 658 zero weight sums. 4 compiled semantic
mutants detected. Actual typed import of the exact canonical #442 div_u64
provider, one PLT32; missing provider link refused. Cold objects and shared
images identical; fixture-only receipt agrees with full source except
provenance. No live calls or original kernel replacement.
 
```
python3 tests/test_linux_sched_psi_weighted_sample_lp64_v1_native.py \
  --compiler /qualified/disjoint/compiler --build /new/isolated/directory \
  --psi-original /retained/psi --minmax-original /retained/minmax \
  --math-original /retained/math64
```
