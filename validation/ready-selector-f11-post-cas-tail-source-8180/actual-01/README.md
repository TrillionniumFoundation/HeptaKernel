# First f11 post-CAS tail observation

The new checker completed once: original **2dfbdd, exit 0**, with 970 complete
stdout bytes, empty stderr and no failure marker. The full 135,565-byte report
and original process record are retained here. Independent source review is
complete; independent review of this actual result is recorded separately.

## Observed relation

All 27 selected instructions, 146 bytes and 28 CFG edges are covered in
[19816,19922) and [19962,20002), bound to the whole original source/object and
all 334 saved decoder rows. The two partitions are exhaustive for arbitrary
u64 event value q and expected value e, without numeric representatives.

| Partition | Trace instructions | Normal fence | Full qword result | RET |
| --- | ---: | --- | ---: | ---: |
| q = e | 19 | MFENCE at 19879 | 0 | 19921 |
| q != e | 18 | None on this path | 66 | 20001 |

All CAS flags are unknown at entry. Fresh ZF writers are CMP 19837 for SETE
19840 and TEST 19860 for branch 19863. Six limited malformed-metadata and
abstract-flags controls were rejected. All nine original inputs and the new
source were wholly reread. ROOT also compared all 27 complete instruction
records against the fixed original decoder without replaying its method.

## Fresh inputs and retained originals

The frozen method 1cfa62de and recipe faed1170 were used unchanged. The new
fixed-data restoration is adopted at fcd70bb0. The separate preparation
completed at **8e6aab, exit 0**: ten mode-0600 files, 1,434,784 bytes,
whole original/copy postreads, and absent future output/stream paths.
Its complete source, plan, report, streams and original read transports
are retained. The new checker received an AST-only parse before its one run.

## Premises and remaining work

Entry at 19816 assumes the written normal CAS contract completed at 19811
with RAX=q and the expected-value cell RBP-1040 still equal to e. This method
does not transfer LOCK or adopt a pre-LOCK proof. Physical isolation of the
complete activation [-1712,16), code, external arguments/results and private
controls remains required. Memory access, MFENCE and epilogue normality,
valid saved controls, stable ownership and disabled CET shadow-stack are
explicit premises. Virtual-address separation alone is insufficient.

No final shared-memory value or rollback after a later fault is inferred.
Old decoders, old proof methods, compiler, target object, CPU emulator and
guest were not invoked. Complete f11 composition, runtime admission and all
seventeen whole-system gates remain separate obligations.
