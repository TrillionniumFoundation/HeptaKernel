# Ordinary supplied uptime/idle numeric presentation
 
Only the original numeric split and four field expressions in
`fs/proc/uptime.c` (blob `433aa947cd574d998258d9063ed276bfa7e62973`)
are source-locked at Linux `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`.
There is no real boot time, clock, time namespace, CPU enumeration, idle
time reading, task, proc, or kernel state access and no formatting.
 
Inputs: three LE u64 supplied words, original signed seconds bit pattern,
normalized nanosecond field (0–999,999,999), and supplied idle nanoseconds.
Outputs: four LE u64 numeric fields of the original two pairs: unsigned
seconds, integer centiseconds, idle seconds quotient, idle centiseconds
from remainder. Wrong shape/non-normalized nanosecond returns encoded
-22 before writing. Original LP64 signed-seconds-to-unsigned cast preserved.
 
Actual four PLT32 imports: three quotient and one remainder, sharing
canonical #442 div_u64 provider source and object identity. 4,488 valid
three-way comparisons against original C O0/O2/O1+UBSan, independent
Python, two native linked images. Every centisecond boundary, full-u64
idle extremes and signed seconds bit patterns. 4 normalized domain and
35 shape refusals, 4 semantic compiled mutants, missing provider link
rejected. Cold objects/shared images identical; fixture-only evidence
agrees except provenance. No actual original kernel function replacement.
 
```
python3 tests/test_linux_sched_proc_uptime_fields_lp64_v1_native.py \
  --compiler /qualified/disjoint/compiler --build /new/isolated/directory \
  --proc-original /retained/proc-stat --time-original /retained/vdso \
  --math-original /retained/math64
```
