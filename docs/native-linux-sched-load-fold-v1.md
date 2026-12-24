# Ordinary copied Linux active-load fold arithmetic
 
The standalone candidate projects original `calc_load_fold_active` on
supplied scalar snapshots only, not the Linux runqueue or any global atomic
load counter. Pin: `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. Input four
LE u64 words (u32 running count, signed LP64 adjustment bit pattern, unsigned
LP64 uninterruptible count interpreted by original cast-to-long, signed
prior active count). Output two LE u64 signed bit patterns: delta and new
active count. Guards reject non-u32 count and signed overflow at each of
the three original arithmetic operations without output writes. Shape error
also returns encoded -22. This domain is explicitly bounded to original C
defined arithmetic and Linux LP64 conversion semantics.
 
12,195 supplied rows: 6,288 valid comparisons against original C O0/O2/
O1+UBSan and an independent Python model; 5,907 width/signed-UB domain
refusals (no C execution on out-of-domain); 99 unchanged cases. 35 shape
refusals and six compiled arithmetic/guard mutants detected. Two cold
native objects match and fixture-only replay agrees except provenance.
No actual task, runqueue, scheduler, global load publication, atomic
or clock operation; no default or production path change.
 
```
python3 tests/test_linux_sched_load_fold_lp64_v1_native.py \
  --compiler /qualified/disjoint/compiler --build /new/isolated/directory \
  --fair-original /retained/fair --loadavg-original /retained/loadavg
```
