# Ordinary copied three-value avenrun presentation
 
The userspace HIA candidate projects `get_avenrun` from pinned Linux
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. It has no global read:
three supplied u64 load values, offset and shift occupy five LE u64 input
words. Three output words equal unsigned LP64 `(load + offset) << shift`
with wrapping semantics. Supported shifts 0–63 only; other shift patterns
or shape return encoded -22 without output writes. Exact original C runs
on a disposable userspace array, not the live kernel.
 
5,632 valid three-way rows across C O0/O2/O1+UBSan, independent Python
model and actual ordinary native HIA. 35 shape and 6 invalid-shift refusals
preserve guards, 4 compiled native mutants detected; two cold objects
identical; fixture-only equals full-source receipt except provenance.
No actual global load access, timer, atomic, or scheduler operation.
 
```
python3 tests/test_linux_sched_avenrun_values_lp64_v1_native.py \
  --compiler /qualified/disjoint/compiler --build /new/isolated/directory \
  --loadavg-original /retained/loadavg
```
