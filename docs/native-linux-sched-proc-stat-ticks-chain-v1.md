# Independent supplied proc-stat raw sum → numeric USER_HZ ticks
 
The original `show_stat` aggregates raw fields before applying
`nsec_to_clock_t`. This test-only ordinary ABI chain uses the exact
previous supplied raw sum candidate and existing canonical #441
`native_linux_times_nsec_to_clock_t_v1` buffer export, with **no copied new
conversion implementation or provider source** in this branch. The external
canonical #441 exact remote commit is
`632afe31944fa4613b3f77c3e3593c670bedab1a`, source blob
`f723aa60955d505d4e02fd90624bed243d2710bb`, receipt and lock blobs pinned
in the source lock. Object rebuilt and identity checked. USER_HZ=100
original fixed profile only; supplied numbers, not a real clock or
CPU-stat query.
 
The host passes each of the actual ten raw numeric sum outputs to the
actual linked single-value conversion ABI. 2,060 supplied rows =
2,058 original C-defined comparisons (6 original sum profiles and 3
original conversion profiles incl UBSan), separate Python, two cold
ordinary linked HIA images; 2 domain refusals. 1,235 rows witness why
sum-before-convert differs from convert-before-sum (including two half
ticks). Missing provider export rejected; same-name mutated conversion
identity and arithmetic divergence detected. Fixture-only replay equals
full-source receipt except provenance. This is a host ABI composition
test, not a new HIA direct import or actual Linux proc path. No actual
CPU, kernel, thread, IRQ, process, filesystem, time source or state
operation; zero actual original kernel replacements.
 
```
python3 tests/test_linux_sched_proc_stat_ticks_chain_v1_native.py \
  --compiler /qualified/disjoint/compiler --build /new/isolated/directory \
  --times-provider-root /exact/checkout/of/pinned/441 \
  --proc-original /retained/proc-stat \
  --time-original /retained/linux-tree --math-original /retained/math64
```
Factory fixture-only replay omits the three original-source options but
still requires the exact existing canonical provider checkout, including
its original receipt and lock. No external network is needed during replay.
