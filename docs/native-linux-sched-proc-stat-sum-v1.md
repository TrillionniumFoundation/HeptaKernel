# Independent supplied raw proc-stat numerical sums
 
Only the ten arithmetic accumulation statements and corresponding output
field order from original Linux `show_stat` in `fs/proc/stat.c` (blob
`79b42f2bfd000560b5fbb39104d0171113ed29e3`) are projected, with original
`enum cpu_usage_stat` locked at
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. This is entirely supplied
numbers; no actual CPU enumeration, CPU-time reading, kernel_stat/IRQ
access, /proc, PID, clock, task, process or scheduler operation.
No time conversion or filesystem operation.
 
Input 41 LE u64 words: count 0–4 followed by four groups of ten supplied
u64 values in original enum order (user,nice,system,softirq,irq,idle,
iowait,steal,guest,guest_nice). Unused trailing groups ignored. Output
ten u64 raw sums in original proc row order (user,nice,system,idle,
iowait,irq,softirq,steal,guest,guest_nice). Unsigned wrapping preserved.
Wrong shape/count returns encoded -22 before output writes.
 
4,156 valid comparisons against exact original C arithmetic with both
CONFIG_SCHED_CORE layouts, each at O0/O2/O1+UBSan (6 C builds), independent
Python and two cold native images. One-hot lane mapping, 2,471 wrapped
sum rows, explicit ignored trailing samples. Two count and 35 shape
refusals, four compiled semantic mutations detected. Cold objects/shared
images identical, fixture-only receipt matches full source except
provenance. Zero actual kernel replacement.
 
```
python3 tests/test_linux_sched_proc_stat_sum_lp64_v1_native.py \
  --compiler /qualified/disjoint/compiler --build /new/isolated/directory \
  --original /retained/proc-stat
```
