# Ordinary numeric NUMA classification projection
 
This isolated user-mode candidate projects the original Linux
`numa_classify` numeric function at pin
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. It consumes only supplied
numbers, never reads any actual NUMA arrangement, CPU, capacity sensor,
kernel task or memory location and does not execute any placement or
scheduling decision.
 
Input six LE u64 words: u32 running count, u32 weight, u64 supplied capacity,
u64 supplied utilization, u64 supplied runnable value, u32 comparison
percentage. Output one LE u64 enum numeric value (0 spare, 1 fully busy,
2 overloaded). Strict comparator and original unsigned LP64 wrap preserved.
Shape/u32 errors return encoded -22 and do not write output.
 
8,912 valid three-way comparisons against original C at O0/O2/O1+UBSan
and independent Python model; class counts 5,270/429/3,213 include unsigned
wrap edge cases. 35 shape and 6 width refusals preserve guards. Five changed
compiled native semantics detected. Two cold native objects identical,
fixture-only replay matches full-source receipt except provenance.
No actual kernel calls or function replacements.
 
```
python3 tests/test_linux_sched_numa_classify_lp64_v1_native.py \
  --compiler /qualified/disjoint/compiler --build /new/isolated/directory \
  --original /retained/fair
```
