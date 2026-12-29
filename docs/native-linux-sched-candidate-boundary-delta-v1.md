# Evidence-only delta to the frozen candidate source boundary

The new frozen remote snapshot describes PR #439 at
d0340b74f466ff9227a5096f3ec59e1d49e46722, 178 commits and 926 paths.
The prior source boundary captured 167 commits and 888 paths at
04a4db27469ac88276579ac3066bc062f33157c2. A second connector comparison
between those exact heads found 11 ahead, zero behind, and 38 files,
all additions: no deletion, modification, rename or source path.
The connector's complete PR path list equals the prior exact list
union those 38 additions. All 38 added blob identities have been
read back at the new exact head and compared locally.

No source candidate count changes. The 110 lane-owned and two
already imported existing HIA source paths are unchanged. The
existing external #434 integer provider is newly *replayed* but not
copied into this tree or counted as a new implementation.

The evidence classes are separately recorded:
* 228,234 rows with possible overlap in six additional supplied
  minmax proof/differential programs;
* 123,646 historical rows in the clean minmax six-test replay
  (also overlaps earlier results);
* 55,969 scalar/profile comparisons in the existing external integer
  provider's public integer subcase including a true i386 C reference.

These are not new independent kernel implementation replacements.
The ledger also binds the original-source excerpt/full provenance
ledger. It is purely read-only bookkeeping, not a further native
execution. To reproduce its byte-for-byte check:

```
python3 -B tools/audit_native_linux_sched_candidate_boundary_delta_v1.py --check
```

No production or real scheduler route changed. Full Linux rewrite
remains unestablished by these supplied numerical tests.
