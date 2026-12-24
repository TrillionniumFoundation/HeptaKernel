# Ordinary supplied window min/max statistical filter
 
Exact original Linux `lib/win_minmax.c` and `include/linux/win_minmax.h`
at pin `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. This mathematical
3-sample approximation tracks a min or max over a supplied time interval;
it is not a true retained-window minimum or maximum for arbitrary inputs.
No live clock, TCP/network/device, task, scheduler or any kernel state
is read or written. All samples and timestamp numbers are copied inputs.
 
Input 10 LE u64 words: mode (0=min,1=max), window, supplied timestamp,
measurement, then previous three (time,value) pairs. All non-mode fields
must fit original u32. Output seven LE u64 words: returned value and
three updated copied pairs. Unsigned u32 timestamp wrap, tie semantics,
strict elapsed threshold and quarter/half comparison preserved.
Wrong width/mode/shape returns encoded -22 before output writes.
 
11,284 valid supplied comparisons against exact original C
(O0/O2/O1+UBSan), separate Python and two native cold builds. Includes
3,072 sequential model-generated copied steps with every snapshot
verified, both min/max, every reset/second/third/slide-once/slide-twice/
quarter/half/unchanged class exercised. Arbitrary copied snapshots are
tested as defined arithmetic, not claimed to be actual reachable kernel
states. 35 shape and 10 mode/width refusals; five actual compiled
semantic mutations detected. Cold objects/shared images identical;
fixture-only agrees except provenance. Zero actual original replacement.
 
```
python3 tests/test_linux_sched_win_minmax_copy_v1_native.py \
  --compiler /qualified/disjoint/compiler --build /new/isolated/directory \
  --original /retained/win-minmax
```
