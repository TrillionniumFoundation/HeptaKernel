# Isolated normal task pair: complete static image evidence

This receipt belongs exactly to source `f15141353bb2dddadbce7e7de284b5437b269471`.
Eight normal fixture images were assembled twice each, linked with 19 complete
native objects, converted to ELF32 and checked against their original ELF64.
The three ordinary objects were reused without recompiling or calling them;
16 unchanged Core providers were each compiled twice with an empty PATH.
The ordinary graph remains 3 objects, 12 records, 4 relocations, capacity 24.
The extra bootstrap providers are not represented as a larger ordinary graph.

All eight static proofs give these actual maxima and fixed policy results:

| Physical stack | Actual maximum | 3 × maximum + 4096 | Reservation |
| --- | ---: | ---: | ---: |
| Boot | 7536 | 26704 | 65536 |
| Fault | 96 | 4384 | 16384 |
| Syscall | 18288 | 58960 | 262144 |
| IRQ | 11328 | 38080 | 262144 |

The source-locked checker preserves the original native analyzer's function
body except for the exact register-only `48 f7 d0` / `not rax` case. The full
19-object disassembly contains three such sites. The separate assembly walk
proves native-call alignment, bank changes and return rules, covers the fixed
positive bootstrap flags and excludes legacy fault-probe success routes.
Generated-only bootstrap changes and every symbol/relocation/loaded section
are recorded in the original build report. No original source or provider is
silently replaced.

`complete-original-files.tar.xz` contains all 682 original build/execution
files and an additional archive member manifest (683 members total). Every
original byte and file mode was decompressed and compared. The compressed
original build report is an exact byte-preserving convenience copy, not a
rewritten receipt. All 203 source identities were also checked against the
Git blobs in the exact source commit. `execution-result.json` records the
actual clean-source build interval and return code. The first attempt to
write this *evidence summary* used a nonexistent image key; the archive and
subject outputs were already complete and were reread without re-execution.

This is **STATIC_PROVED**, not guest qualification: 0 new task-owner entries,
0 guest executions, 0 deliberately executed faults, 0 protected-memory probes
and 0 modified-machine-code executions. Actual hardware task termination,
wait wakeup/continuation, read-only post-halt trace comparison, the default
runtime wait4 interface, generic fork/scheduling and resource reclamation
remain unqualified by this receipt. The original ordinary component's
compile proof is retained separately at `5b07ebd9a240e7e8cc91d5a256ca72b40802102a`.
