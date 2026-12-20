# Fresh native validation of main's accounting components

The complete accounting integration at
`0bf8c766df5974bebd556a43f0a16ec6574433c7` now has current-source execution
evidence: 323 CPU-time adjustments, 209 adjusted resource snapshots and 142
resource operations, for **674 fresh external native entries**. Every original
source/preparation/build/native verification/host/saved stage completed. The
durable operator job exited zero with complete durable logs; all 21 commands
exited zero.

| Component | Objects | Records | Exports | External relocations | Host entries |
| --- | ---: | ---: | ---: | ---: | ---: |
| CPU-time values | 1 | 1 | 1 | 0 | 323 |
| Adjusted resource snapshot | 3 | 8 | 5 | 3 | 209 |
| Resource values | 1 | 3 | 3 | 0 | 142 |

The successful fresh checkout bound all 97 input files to the published commit
and tree `2f4930a13347b409b4408f81cd345734ded8742c`. Source gates before and after
the run produced identical results. Eight original Core/Disjoint producer input
files and the full Disjoint qualification were identical on final reread. The
existing validated producers were used without a new bootstrap; the accounting
objects themselves were freshly compiled.

Complete evidence, original reports, first-attempt failure, archive identities
and an independent no-execution verifier are retained in
[`validation/native-task-accounting-main-20261220/`](../validation/native-task-accounting-main-20261220/README.md).
The 1,271-file archive includes all sources, producer copies, native objects,
four-phase journals, original guarded roots, command receipts and saved results.
The original historical 532 entries retain their own source attribution.

The standalone 65,536-byte stack capacity, three-times calculation, 4,096-byte
reserve, full case counts and original independent oracles are unchanged. The
required standalone stack sizes are 17,152, 23,488 and 17,248 bytes respectively.

This closes the accounting component's missing fresh main-candidate execution
evidence. Default boot/runtime paths remain unchanged. Actual scheduler samples,
real task/group authority and locking, `getrusage`/`wait4` dispatch, user-memory
copyout and guest integration are separate runtime work. This campaign performs
zero real `getrusage`/`wait4` calls and zero guest executions. Full Linux acceptance
remains **HOLD**.
