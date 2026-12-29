# Independent supplied weighted statistic → EMA → numeric fields chain
 
This test-only composition connects actual native copied weighted
sample output (#439), copied PSI average V2 (using canonical #434 sample
and #442 math provider) and copied PSI numeric presentation. It uses a
supplied independent period, prior three averages, missed-word and
independent display total; the normalized sample is supplied to the
EMA math, **not** treated as a cumulative total. No actual CPU enumeration,
group total update, PSI, process, kernel, timer or clock. This is an
ordinary host ABI data flow test, not an actual Linux path or internal
HIA buffer-to-buffer call. Actual typed arithmetic imports are real inside
the linked individual candidate objects.
 
Eight pinned objects, including both V1 and V2 averages, two canonical
cross-lane providers and the load scalar providers, linked in one ordinary
shared image. 4,309 supplied rows = 4,221 original-C-defined comparisons
across actual source-locked arithmetic statement fragments and full
`calc_avgs` (C O0/O2/O1+UBSan), independent Python, two V1 and two V2
linked native chains, plus 88 domain refusals. No out-of-domain original
C executed. Missing any of four arithmetic dependencies rejects link,
same-name wrong sample provider identity and actual arithmetic divergence
detected. Cold object sets and shared images byte-identical. Fixture-only
replay equals full-source receipt except provenance.
Historical sample overlap explicit, zero actual Linux replacement or
live scheduler calls.
 
```
python3 tests/test_linux_sched_psi_statistical_chain_v2_native.py \
  --compiler /qualified/disjoint/compiler --build /new/isolated/directory \
  --psi-original /retained/psi --minmax-original /retained/minmax \
  --math-original /retained/math64 --time-original /retained/time \
  --loadavg-original /retained/loadavg
```
