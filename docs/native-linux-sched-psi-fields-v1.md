# Ordinary supplied PSI numeric presentation fields
 
Source-locked original Linux `psi_show` numeric fields (only the six
LOAD_INT/LOAD_FRAC expressions and total unit conversion, not the real
state selection or display operation), pin
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. Input four LE u64 supplied
values: three fixed-point raw averages and supplied total nanoseconds.
Output seven LE u64 fields (three integer/fraction pairs and total in
microseconds). No actual PSI, proc, system, CPU, task, clock, group
selection or formatting operation; supplied values only. No rounding
offset is added for PSI display.
 
Caller has one actual R_X86_64_PLT32 typed reference to canonical math
`div_u64` provider from #442 as pinned in PSI averages source lock.
Missing provider rejects link. 6,168 three-way comparisons against actual
original source-locked expressions using disposable copied C fields
(O0/O2/O1+UBSan), independent Python and two cold linked HIA images.
Full 2,048-residue sweep, microsecond boundaries and u64 total extremes.
35 shape refusals leave guards unchanged; four compiled semantic mutants.
Both cold objects and shared images identical; fixture-only matches
full-source receipt except provenance. No actual original kernel
replacement.
 
```
python3 tests/test_linux_sched_psi_fields_lp64_v1_native.py \
  --compiler /qualified/disjoint/compiler --build /new/isolated/directory \
  --psi-original /retained/psi --time-original /retained/time \
  --math-original /retained/math64 --loadavg-original /retained/loadavg
```
