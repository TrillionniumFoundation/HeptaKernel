# Ordinary copied load-average numeric presentation fields
 
Exact pinned Linux `fs/proc/loadavg.c` (blob
`817981e57223ef62a362f9c57319c125e1e9b6b8`) at commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d` applies
`get_avenrun(avnrun, FIXED_1/200, 0)` and formats three integer/fraction
pairs. This standalone HIA candidate uses only supplied raw load-average
numbers. It does **not** access /proc, actual global load, thread count,
running task count, PID namespace, or any process/kernel state.
No formatting, filesystem or system operation is performed.
 
Input three LE u64 raw fixed-point supplied values, output six LE u64
numeric fields (integer, two-digit fraction for each lane). Original
unsigned wrap on rounding offset 10, mask 2047, shift 11, floor fraction
conversion preserved. Wrong buffer length returns encoded -22, no writes.
 
6,444 valid comparisons: actual original numeric source statements/macros
in isolated C at O0/O2/O1+UBSan, independent Python model, two cold native
images, and a separate host-driven chain of existing native avenrun and
loadavg candidates. Full 2,048-residue sweep across three lanes, wrap and
carry cases. 35 shape refusals and four compiled semantic mutants detected.
Both cold native images byte identical; fixture-only receipt equals full
source except provenance. Actual Linux replacement/live execution zero.
 
```
python3 tests/test_linux_sched_loadavg_fields_lp64_v1_native.py \
  --compiler /qualified/disjoint/compiler --build /new/isolated/directory \
  --original /retained/loadavg
```
The optional source directory additionally contains the pinned
`fs/proc/loadavg.c` saved as `proc-loadavg.c`; fixture-only mode does not
require upstream bytes.
