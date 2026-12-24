# Ordinary copied signed load-imbalance comparison
 
Original Linux `load_too_imbalanced` and `abs` macro at pin
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, exact source fixtures.
Six LE u64 supplied values represent original signed source/destination
loads and original unsigned copied previous loads/capacity fields that
are converted to signed LP64 locals. Only numeric arithmetic is projected;
no actual NUMA topology, task, CPU, memory placement, scheduling or
movement is read or performed.
 
Output is one LE u64 boolean for the strict original comparison. Domain
guard checks each signed product via unsigned magnitude bound and quotient,
each signed subtraction and LONG_MIN absolute value before output. Invalid
original C domain or wrong buffer length returns encoded -22 with no output
write.
 
10,112 rows = 4,744 original-C-defined comparisons across C O0/O2/O1+UBSan,
independent arbitrary-precision Python model, actual native HIA; 5,368
domain refusals (5,131 product, 155 subtraction, 82 abs LONG_MIN) never
execute original UB. Valid decisions 2,462 false / 2,282 true. 35 shape
refusals and five actual compiled semantic/guard mutations detected.
Cold objects identical, fixture-only replay receipt agrees except provenance.
No original kernel replacement or live execution.
 
```
python3 tests/test_linux_sched_load_imbalance_lp64_v1_native.py \
  --compiler /qualified/disjoint/compiler --build /new/isolated/directory \
  --fair-original /retained/fair --math-original /retained/linux-math
```
