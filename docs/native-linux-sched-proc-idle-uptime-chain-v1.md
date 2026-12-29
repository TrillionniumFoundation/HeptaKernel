# Independent supplied idle sum → uptime numeric presentation
 
A standalone host ABI composition of existing ordinary native raw
proc-stat sums and copied uptime fields, sharing the #442 canonical
typed quotient/remainder provider. The idle sum output lane is passed
as the supplied idle nanoseconds; supplied independent normalized
uptime seconds/nanoseconds form the other pair. No original live path,
actual kcpustat reads, CPU enumeration, boot time, namespace, clock,
proc or task state. The real stat and uptime routines may observe
different live snapshots; this only compares identical supplied numbers.
 
2,096 copied rows = 2,093 original-C-defined comparisons across the six
original sum profiles, three original uptime split profiles including
UBSan, independent Python, two actual linked ordinary HIA images; three
domain refusal cases. Includes 989 wrapped supplied idle sums. The
actual average-independent raw sum output is consumed as the numeric
presentation input, not separately recomputed by native chain host.
All three source/object identities pinned to existing receipts.
Missing arithmetic provider rejects linking; same-name changed division
provider identity and actual semantic divergence detected. Two cold
object sets and linked images identical, fixture-only receipt agrees
except provenance. Test-only, no new native algorithm or actual kernel
replacement.
 
```
python3 tests/test_linux_sched_proc_idle_uptime_chain_v1_native.py \
  --compiler /qualified/disjoint/compiler --build /new/isolated/directory \
  --proc-original /retained/proc-stat --time-original /retained/vdso \
  --math-original /retained/math64
```
