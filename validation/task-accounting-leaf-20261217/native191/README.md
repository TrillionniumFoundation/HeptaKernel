# accounting191 original build and native-report evidence

This validation increment preserves one completed, bounded local build of the
ordinary per-task accounting record reducer and verification of the same original
native report. The controller completed with exit 0 in 23.33026434400017 seconds.
Build took 10.819465943997784 seconds; native-report verification took
2.09101678099978 seconds. Both child groups were confirmed absent after normal
exit, with empty stderr and no recorded signals or cleanup errors. Original
launch, terminal, stdout, stderr and exit receipts remain unchanged.

## Actual build evidence

The original build produced one fresh HIA object with three ABI records, zero
external relocations, three ordinary exports, 992 metadata bytes and 30,132 text
bytes. The passive reviewer compared complete object and linked-library text
and metadata, all export addresses, the original prelink bundle/output, and
both complete compiler stdout objects. The two completed component compiles
are byte-identical. One completed source pair and two component compiles are
recorded. The separate prelink tool was also compiled and executed by the
original build. Its artifacts and receipts are retained separately; no total
compiler-process count is inferred from the completed component count.

| Export | Ordinary ABI parameters | Recorded required stack |
| --- | --- | ---: |
| native_task_accounting_leaf_init | read buffer, mutable buffer | 18,976 bytes |
| native_task_accounting_leaf_apply | read buffer, mutable buffer | 24,880 bytes |
| native_task_accounting_leaf_snapshot | read buffer, mutable buffer, mutable buffer | 20,896 bytes |

All three use contract 1, return u64 and declare read/write/trap effects. The
maximum is 24,880 bytes under the unchanged 65,536-byte policy. The reviewer
checked each original formula: three times the reported export stack plus one
return address, plus 4,096 reserve bytes. Original library, checker, policy and
decoder identities were bound to the retained evidence. Reported critical-chain
addresses lie within complete verified text, and recorded UD2 bytes match.
The decoder and stack analyzer were not rerun. Internal function boundaries
were not independently decoded. Full-runtime/syscall stack and exception-freedom
proofs remain open.

The frozen isolated source overlay has 221 files: 215 unchanged dependencies
from snapshot180, five frozen accounting188 production sources and one
validation-only wrapper. It is not a whole Git checkout or a current-owner
tree. Every source byte and origin identity was checked. The active closure
contains 71 sources, including 24 tool sources. All active current bytes equal
both saved stage copies, and the two critical Python ASTs match the original
report. The reviewer did not import project code. Previously stopped transitive
files were read only for their recorded byte identities.

All eight original compiler inputs are preserved, including the original
compiler report and source candidates. All 27 local source locks match. Current
system-tool bytes also match the original recorded identities; those tools were
not executed by the reviewer. Original system-tool binaries and the upstream
compiler checkout are absent from the retained package. No new toolchain
qualification replaces those limits.

## Original execution and passive review

The original report has subject_entry_calls=0, host_runtime_qualified=false and
native_admission_gate_executed=true. Its linked-library receipt has no subject
observations. This increment establishes original object/build/report evidence.
A later ordinary host campaign, including host194, is a separate evidence set.

The earlier wrapper/driver peer remains source-only. The new independent review
checks completed original archives, ELF bytes, source/tool identities and
terminal receipts. It reruns no builder, original validator, model, compiler,
decoder, stack analyzer, subject code or CI, and does not promote the earlier
source peer into a native review.

## Complete retention

original-evidence.tar.xz is the unchanged original 191 archive: 999,932 bytes,
SHA256 371a8a7278989a5a4091f326e98a1423d162241b0e3094a9db5eee69a2c60ebd.
All 277 regular members, containing 10,122,541 original bytes, were read back
against the original index and frozen files. Both inner stage archives contain
87 members and are byte-identical. They preserve the exact 68,524-byte native
report, SHA256 9adba0b19ed88eb9ebd107dd6ef49056aeeae22a04074f25144978641d986337.
All original absolute report paths remain literal.

audit-and-retention.tar.xz retains the new reviewer and byte reader, actual
stdout/stderr/exit and tool originals, original final handoff and indexes, both
closure tool receipts stored outside the frozen build directory, and this
increment's preparation source and summaries. bundle-index.json provides every
member's original path, mode, size and hashes. Both binary archives and all
retained members were fully read back during packaging. No original build or
source file was edited, and no signed download URL or private transport record
is included.

## Remaining implementation scope

The component reduces externally supplied ordinary per-task records. Real
scheduler, CPU, MM and I/O event production, synchronized task-group aggregation,
child-reap ownership, syscall dispatch and user copyout remain unproved. Original
real_task_accounting_sampled=false, actual_kernel_accounting_events=0,
actual_wait_syscalls=0, user_memory_access=false, fault_behavior_qualified=false,
syscall_complete=false and full_linux_acceptance=HOLD are preserved.

Only new validation paths are proposed. No production source, compiler policy,
coverage ledger, default route, main branch or stopped execution path is changed.
Earlier UNKNOWN executions remain UNKNOWN.
