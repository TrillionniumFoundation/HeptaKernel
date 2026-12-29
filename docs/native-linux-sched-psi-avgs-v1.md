# Ordinary copied PSI statistical averages
 
The original Linux `calc_avgs` complete pure numeric body at pin
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, PSI source blob
`4e152410653de032b60611cebdce2d6ce1808819`, plus original exponents and
math64 division wrappers are source-locked. Only supplied numbers are used:
no actual PSI, CPU state, process accounting, timer, clock, kernel or
scheduler operation.
 
Input six LE u64 words: previous 10/60/300-second fixed-point averages,
missed-period signed int bit pattern represented in u32, supplied sample
time and period. Output three updated averages. The original
`div_u64(time * 100, period)` takes a u32 divisor: this intentionally
preserves low-u32 narrowing for wider valid supplied periods, rejects
low-u32 zero and non-u32 missed encoding before writes, and preserves
unsigned product/scale wrap. Negative signed missed bit patterns are
passed as their original converted unsigned count to calc_load_n.
 
Caller has seven genuine typed HIA references (3 calc_load_n, 3 calc_load,
1 div_u64), plus one transitive calc_load_n→calc_load reference. Exact
canonical division provider from #442 commit
`ef8a05240f1408792324d1036584e69fb1ed2fb1` is carried at the same canonical
source and receipt paths (source blob
`b7726b81864d67696159e8697beb1f95e26a1c63`), no duplicate implementation.
No host math is used in native recurrence.
 
4,856 supplied rows = 4,726 original-C-defined cases with original C
O0/O2/O1+UBSan, separate Python and two actual linked cold HIA images;
130 domain refusals before C, 35 shape refusals. Valid overlapping counts:
4,348 narrowed nonzero periods, 4,233 time×100 wrapped products,
2,264 negative missed int bit patterns. Missing any provider rejects
link, wrong imported width rejects compile, same-name changed provider
identity rejected; five actual compiled semantic mutations found.
Cold objects and linked shared images identical, fixture-only receipt
agrees except provenance. Zero actual Linux function replacement.
 
```
python3 tests/test_linux_sched_psi_avgs_lp64_v1_native.py \
  --compiler /qualified/disjoint/compiler --build /new/isolated/directory \
  --psi-original /retained/psi --math-original /retained/math64 \
  --loadavg-original /retained/loadavg
```
