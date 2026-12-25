# Full HIA Linux Kernel Rewrite: Gap Audit

## Current scope update — 2026-12-25

The current `compatibility/coverage.json` contains 17 gates (13 in progress,
four not implemented), 422 syscall rows (41 in progress, 381 not implemented)
and 659 source-family rows (four in progress, 655 not implemented). Both
completeness flags remain false; no whole-system gate is complete. These
figures supersede earlier inventory totals for current planning. Historical
dated records below retain their exact original source scope.

New ordinary native qualification covers seven byte/string exports, seven
owned-list exports, and public shared-runner bitmap rank/replacement. Their
actual execution and saved verification are documented in
[implementation status](implementation-status.md). Default kernel composition,
the full current-image regression matrix, SMP ordering, upstream test suites,
whole-system workloads and complete pinned-source coverage remain separate
obligations.

## Runtime98 default startup integration — 2026-12-20

The default disk-init path now selects `disk_init_syscall_start_boot.S`,
links the unchanged 97-object prefix plus one closed native HIA startup
coordinator, and uses 25 assembly CALL sites. The coordinator preserves the
GS-before-setup order and complete 64-bit status propagation.

The fresh 98-object build, seven binding/stack campaigns and two complete
fixed disk-init guest campaigns passed: **468 rejection checks, 24 PC/Q35
boots, 616 actual syscalls and 616 completed returns**. Required/configured
stack bytes remain 65,056/65,536 for boot, 16,048/16,384 for fault, and
172,048/262,144 for both syscall exit and callback completion.

The [integration contract](native-disk-init-syscall-start-runtime.md) and
[qualification records](../validation/native-disk-init-syscall-start-runtime-20261220/README.md)
bind this increment's actual source and image identities. The 82-target matrix
and whole-Linux obligations retain their separate status. Timer activation,
callback dispatch, loader-alias startup and general task/process semantics
remain active work. The older checkpoint below retains its own evidence.

## Retained source and scope update — 2026-12-20

This read-only update is bound to published main
[`89c7724ebb024ab33f052d32e7ceaf36306a4610`](https://github.com/TrillionniumFoundation/HeptaKernel/commit/89c7724ebb024ab33f052d32e7ceaf36306a4610).
It preserves the historical records below and does not grant them credit for
a different candidate.

| Obligation or inventory | State at the inspected published source |
| --- | --- |
| Whole-system gates | 17: 12 IN_PROGRESS, five NOT_IMPLEMENTED; zero complete gates |
| x86 syscall-table rows | 422: 40 IN_PROGRESS, 382 NOT_IMPLEMENTED; zero complete rows |
| Source-family obligations | 347: three IN_PROGRESS, 344 NOT_IMPLEMENTED; zero complete families |
| Source-family distribution | arch 21, drivers 144, fs 76, net 66, security 13, kernel 22, mm 5 |
| Complete source inventory | `inventory_complete=false` |
| Complete rewrite | `full_rewrite_complete=false`; full Linux acceptance HOLD |
| Static target-source paths | 440 `src/` .hepta paths and 41 non-HIA paths under the existing closure suffix filter |

The partial family rows are `drivers/block`, `drivers/virtio` and `fs/ext2`.
The complete Git tree was read without truncation. These path counts do not
mean the full closure checker was executed, and the overlapping inventories
are not completion percentages. The five NOT_IMPLEMENTED gates still cover
scheduler/processes, concurrency/ordering, upstream test compatibility,
whole-system workloads and complete HIA closure.

### Published components and the default-runtime boundary

| Increment | Scoped completed evidence | Remaining default-runtime boundary |
| --- | --- | --- |
| [Accounting owner](native-task-accounting-owner.md) | Final r2: 2,194 native entries, three objects, saved replay and maximum 23,824/65,536-byte stack | Supplied identity and aggregates do not establish authenticated current-task acquisition or scheduler sampling; no guest usercopy or default routing |
| [Getrusage stack-v2](native-task-getrusage-stack-v2.md) | 1,091 subjects plus three controls; planner/copyout/frame require 56,272/62,416/65,344 bytes | The standalone capacity blocker is closed for these exact graphs; actual caller/stack ownership, real guest transfer and default syscall 98 remain open |
| [GS/SYSCALL startup](native-disk-init-syscall-start.md) | 144 ordinary-provider subjects, 576 control entries, 12 PC/Q35 boots, four actual SYSCALL entries and two SYSRET returns | Independent component qualification; the separate default-runtime98 candidate is not accepted |

The production builder at this commit still selects
`arch/x86_64/disk_init_boot.S` and requires **97 native objects and 26 assembly
CALL sites**. The bootstrap still invokes the GS and SYSCALL setup providers
as separate calls. No default-runtime98 success is implied by the component
guest campaign or by its independently measured 18,304-byte stack reservation.

The separately prepared loader-alias-retirement coordinator and its 16-file
package remain local, awaiting recovery and independent integration readback.
They are not part of this published source or default image. The separate
local owner-to-getrusage composition is incomplete and has no qualified host
subject campaign. It is outside this published source and accepted results.

### Current observations and next integration boundaries

The owner-v2
[run 50617949873](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/50617949873)
has completed successfully at `9a8eac1a96b0b092362e0d26f770f189b6423386`.
The separate 82-target
[run 50422014620](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/50422014620)
has completed with conclusion `cancelled` at
`61aaef44a4035141cdaa0827238610fbf999b045`; it supplies no complete-matrix
PASS. The earlier 27 focused runtime97 campaigns retain their own successful
receipt. These observations remain exact-source evidence.

The remaining default integrations supported by already published components
include GS/SYSCALL startup, timer activation and callback dispatch. Each needs
its actual root/transport binding, complete image and unchanged-policy stack
proof before guest and runtime qualification. The existing timer-import
profile remains separate from the frozen bootcall allowlist. Callback terminal
selection retains the full-width action contract. The published task-domain,
paging and workspace components likewise still need genuine physical
ownership, selected-address-space activation and cleanup evidence. None of
these bounded integrations closes the whole-Linux gates by itself.

The earlier 424-source, 39/383 syscall and historical missing-evidence counts
below remain attributed to their original source snapshots.

## Retained source and progress update — 2026-12-18

Runtime93 source `d587079d7b23d7cb5756756c872e8c837f77171c` passed its
unchanged 12-campaign descriptor-activation workflow. Main publication
`bd4060f29d072f6f406da60d04550220a3ee96d5` preserves the original compressed
qualification report and the completed runtime91 core archive. Runtime94 source
`78e406b69b839ae5133cd40a5f8eed0489d45afe` has passed a fresh complete build, independent readback and all 17 focused
campaigns, including 38 actual guest boots. Runtime95 source `d420f7ae` has
passed its fresh complete build and all 21 individual campaigns, including 42
actual guest boots, 1,074 syscalls and 1,068 completed returns. Its original
aggregation failed on the compiler-inventory count. Corrected checker `b21d94a3`
has passed an independent reaggregation of the unchanged original evidence,
verifying the actual 11 top-level identities plus the separately qualified IRQ
profile. The original failure is retained, with zero new execution credit from
reaggregation. The complete result is in
[the runtime95 qualification](../validation/native-disk-init-runtime95-qualified-20261218/README.md).

Each result below belongs to its exact source, image and original execution.
A later successful campaign does not reclassify an earlier failed attempt.

The main tree at `1a7bf42373cdd91b23827df26b89025aebfc22af` contains **424 HIA files under `src/`**, including task-domain, callback-dispatch and timer-activation components. The qualified runtime96 source `f0665c86` contains 412. The 318-file
historical figure below belongs to the 2026-12-10 record. The whole-Linux
`compatibility/coverage.json` ledger at that retained snapshot was:

| Obligation | Retained ledger state |
| --- | --- |
| Whole-system gates | 17 total: 12 `IN_PROGRESS`, 5 `NOT_IMPLEMENTED` |
| x86 syscall-table rows | 422 total: 39 `IN_PROGRESS`, 383 `NOT_IMPLEMENTED` |
| Source-family obligations | 347: arch21, drivers144, fs76, net66, security13, kernel22, mm5 |
| Complete source inventory | `inventory_complete=false` |
| Complete Linux rewrite | `full_rewrite_complete=false`; full Linux acceptance **HOLD** |

These overlap and must not be converted into a completion percentage. The five
unimplemented whole-system gates cover scheduler/processes, concurrency/ordering,
upstream test compatibility, whole-system workloads and full HIA closure.
Bounded process, PIT and memory fixtures do not close those broader gates.

A [complete-tree comparison of two existing development branches](hia-branch-integration-audit-20261218.md)
found 39 task authority/pool source paths that can be added without conflicts,
and 346 wider-runtime/wait source changes with 42 overlapping paths to reconcile.
The task authority/pool, domain owner/paging and four versioned VM graphs have
since been integrated with their original source and fresh scoped evidence.
The state and request campaigns completed 4,461 and 4,600 ordinary native calls
respectively. The task-memory main workflow now retains four compile jobs and
two locally qualified behavior jobs. The default disk-init kernel still needs
their combined ownership and live execution path. The branch audit is distinct
from this main-line coverage ledger.

### Completed work and remaining qualification

| Source or layer | Implementation | Observed result | Remaining obligation |
| --- | --- | --- | --- |
| HMAC source `61b75bf7` | Native HIA HMAC-SHA256 sharing unchanged original SHA-256 providers | 373 native calls,294 oracle comparisons,seven RFC vectors,57 provider-failure cases; original evidence retained | Kernel API integration and any constant-time claim |
| Runtime91 source `d7bed048` | Normal syscall completion count/result/frame-scalar publication in HIA | Complete build/readback;1,248 host calls;96 transport returns;62 binding,19 callback-stack and57 exit-stack controls;12 readonly boots with308 syscalls/returns | Normal and process attempts remain unqualified after SIGKILL; full current-image matrix |
| Runtime93 source `d587079d` | HIA fatal-stop and descriptor activation, with original privileged terminals shared | All12 workflow campaigns PASS;93 native objects;25 assembly CALL sites;34 guests,766 syscalls,760 returns; original3×+4096 stack margins | Complete current-image runtime matrix and the whole-Linux gates |
| Runtime94 source `78e406b6` | HIA CR3/PIC sequencing and observation publication | All17 focused campaigns PASS;fresh94-object build/readback;1,154 host calls;368 transport entries;98 new binding controls;38 actual guest boots;24 assembly CALL sites | Complete current-image matrix |
| Runtime95 source `d420f7ae`; checker `b21d94a3` | Ordinary HIA descriptor invocation/count/result coordinator | Fresh 95-object build; all 21 individual campaigns PASS; 902 component-suite calls, 384 transport calls, 119 final-image binding checks, four stack proofs and 42 guests; corrected reaggregation PASS with original aggregation FAIL preserved | Complete current-image 82-target matrix and whole-Linux gates |
| Runtime96 source `f0665c86`; component `fe122bf8` | Device clearing, readiness/phase3 and snapshot count in HIA | Original GitHub run 50291831918 completed successfully: fresh 96-object image, 24 campaigns and 42 guest boots; original component and transport evidence retained | Current-image 82-target matrix and whole-Linux gates remain separate |
| Runtime97 source `61aaef44`; component `f1aee20b` | Phase4 and wrapping import count in ordinary HIA, connected through the production builder, image binding and qualification workflow | Original GitHub run 50306654656 PASS: fresh 97-object image, four stack proofs, all 27 focused campaigns, 42 guest boots, 1,074 syscalls and 1,068 returns; main advanced to the exact qualified source | Current-image 82-target matrix in run 50422014620; whole-Linux gates remain open. Completed-job log and report identity are retained in the runtime97 qualification directory |

Runtime93 requires65,056/65,536 bytes for boot,16,048/16,384 for fault and
172,048/262,144 for syscall-exit and callback completion. Every result retains
the factor of three plus4,096-byte reserve. The compatible-binutils retry
changed the task-local inspection environment, not the checks, compiler locks
or capacity policy. The earlier binutils2.46 attempt remains failed.

Runtime91's normal retry completed twelve individually passing cases but was
killed before final custody verification. Its report remains `FAIL`. The later
allocator attempts also receive no qualification credit. The final91 core
archive contains34,960 verified entries and is stored as49 ordered Git blobs;
its reconstruction manifest binds the original77,026,296-byte XZ stream.
Failed or running attempts are outside that archive's scope.

The local runtime94 build at the earlier `75cadea2` source was killed with exit-9.
Its temporary output was lost when the executor restarted before the archival
command could run. The observed failure is retained as a diagnostic, with no
build or guest credit. Separately, inspection found a stale build-entry93/25
inventory assertion; `78e406b6` corrects it to94/24 and has since completed a
fresh remote build. The signal is not attributed to that assertion.

### Descriptor-start ownership and scope

The initial proposed155,752-byte GDT-to-TSS mutable view would also have covered
live page tables and unrelated contexts. Runtime95 instead moves only
`descriptor_state` from `0x4c14b0` to existing padding at `0x426068`.
The original16-byte location stays reserved. The new4,216-byte view contains
exactly IDT/TSS4200 plus observation16, while request2128 and GDT72 remain
separate, pairwise-disjoint public views.

The component checks all shapes before access, increments the counter at4200,
borrows only the original4200 table bytes, invokes the unchanged descriptor
provider once, then zero-extends its u32 result and publishes it at4208.
A deliberately dirty upper half of RAX is covered by the host tests. Malformed
public views refuse with full-u64 `-22` before access or import.

The bounded linked-layout proof preserves all existing GDT/IDT/TSS, context
and writable stack/context addresses, .data/.rodata contents and .bss size
in that layout-only comparison. In the integrated image, readonly roots follow
the growing native text and are rebound from final ELF symbols. Its unexecuted
external stubs are explicitly scoped; they do not qualify the final runtime.
The component's transitive native bound is5,496 bytes, or5,504 with an external
CALL. The complete runtime95 image has passed its own global stack proofs under the unchanged capacity policy.

The qualified 95-object integration preserves all 94 predecessor objects and 12
compiler profiles, appends one ordinary caller and one two-object closed graph,
retains 24 assembly CALL sites, and preserves the bootcall aggregate at three
blocks/2,656 bytes/eight records/five external calls.

### Assembly decisions still needing migration

| Remaining region | Work required |
| --- | --- |
| Pre-long-mode bootstrap | HIA-capable production of the32-bit entry path and initial mapping/permission decisions |
| Phase2 and user-entry progress | Phase3 and phase4 owners are qualified in runtime96 and runtime97 respectively; migrate the remaining phase2 and entry decisions with unchanged admission order |
| Snapshot/import startup | Runtime96 device preparation and runtime97 import preparation have passed their respective full focused workflows; preserve the original snapshot and imported-root custody when composing later owners |
| Loader-alias retirement | Move its invocation count and full-result publication around the existing terminal |
| Timer startup and user entry | The separately released timer-import profile and coordinator host qualification are on main; connect count/status sequencing and prove its complete image and guest paths |
| Callback exit dispatch | The ordinary HIA dispatcher and host evidence are on main; connect it to the actual full-width terminal-exit transport and requalify the complete image |
| Hardware trap entry | Separate vector policy from architectural register/stack capture and prove each produced boundary |

The existing bootcall.v1 release admits five named privileged imports and does
not admit `native_disk_init_timer_start`. Extending its allowlist in place would
change the released qualification boundary. The new timer-import profile has its own
version, metadata admission, bootstrap reproducibility and object observer, while
preserving the existing release byte for byte. Its complete runtime image still
requires independent final-image and guest proofs.
Register/stack transport also remains an explicit full-HIA production obligation;
calling it transport does not complete the source closure gate.

### Dependency order for continued implementation

1. Complete the current frozen runtime's native build/readback, physical and stack
   proofs, positive guests and refusal guests, then its complete runtime matrix.
2. Move the remaining assembly decisions into HIA with exact provider sharing,
   full result-width handling and observed lifetime/order preservation.
3. Connect existing memory, syscall and process components to actual ownership,
   allocation failure, teardown, restart, signal, concurrency and user-fault paths.
4. Extend implementation and Linux differential evidence across every architecture,
   driver, filesystem, network and security family in the complete inventory.
5. Complete upstream tests and whole-system workloads before changing whole-kernel
   closure flags.

## Historical snapshot — 2026-12-14

## Snapshot and conclusion

This audit records the repository state inspected on 2026-12-14. The inspected `main` ref resolved to commit `c140549d67563f9f00ffb7536a78ffb908d525be`.

**Result: HOLD — the complete Linux kernel rewrite is not closed.** This is not a claim that the existing HIA work is small: the repository contains substantial native HIA components, compiler locks, guest campaigns, Linux differential references, and detailed engineering notes. Those bounded results must not be conflated with a complete HIA-native Linux kernel.

The repository's own whole-target closure record, `validation/pinned-linux-shmem-reference-20261210/whole-target-closure.json`, reports:

- `status: HOLD`
- `independently_qualified: false`
- `mechanical_conditions_complete: false`
- `hia_source_count: 318`
- `flags_pending: inventory_complete, full_rewrite_complete`
- `pending_counts.gates: 17`
- `pending_counts.x86_syscall_rows: 422`
- Missing evidence counts: 6 gates, 347 source obligations, and 397 syscall obligations.
- 40 explicitly enumerated non-HIA target-source files remain, primarily x86-64 assembly/bridge/include files.

The closure record pins the Linux baseline to commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d` (Linux 7.3.4). Its own limitation is important: receipts are untrusted declarations; even a mechanically ready result would not prove the evidence claims, full Linux compatibility, or HIA semantic safety. Independent review of the exact candidate remains required.

## Unclosed gates

The closure record lists all 17 pending gates:

1. `scope-source-inventory`
2. `hia-target-purity`
3. `hia-machine-semantics`
4. `reproducible-build`
5. `boot-platforms`
6. `memory-management`
7. `scheduler-processes`
8. `linux-user-abi`
9. `vfs-filesystems`
10. `block-storage`
11. `networking`
12. `drivers-platforms`
13. `security-isolation`
14. `concurrency-ordering`
15. `upstream-test-compatibility`
16. `whole-system-workloads`
17. `full-hia-closure`

These are acceptance obligations, not a suggested two-task-per-hour schedule. Work must proceed across independent source families where dependencies permit, while preserving a single coherent candidate identity and evidence chain.

## Immediate blockers evidenced by the current closure record

### 1. Source inventory and source-bound evidence

The closure checker requires the entire pinned Linux source and behavior; it explicitly says that the first x86-64 tranche does not reduce the scope. The current closure record still reports 347 source evidence obligations missing. The next step is to reconcile every upstream source identity against its candidate implementation and attach evidence bound to the exact candidate source hash. A source-family count or a generated manifest alone is not proof of implementation.

### 2. HIA target purity

The closure record enumerates 40 target-source files that are not HIA. They include the boot entry, native privileged-operation bridges, guest PIT/IRQ paths, networking views, and VFS guest bridges. Each must be classified as either:
- replaced by HIA-native code and removed from the target execution path; or
- explicitly justified as a minimal platform/ABI boundary, with a documented and tested contract.

The stated target is a fully HIA-rewritten Linux kernel, so unexplained executable assembly or C bridge dependencies cannot be silently counted as completion.

### 3. Linux syscall and ABI coverage

The closure record still has 422 x86 syscall rows pending and 397 syscall evidence items missing. Coverage must establish exact register widths, argument validation, error precedence, side effects, signal/restart behavior, memory-fault behavior, and architecture-specific ABI semantics. A selected syscall subset or bounded guest fixture is not full Linux ABI closure.

### 4. Machine semantics and compiler trust

The repository locks compiler inputs and records self-rebuild steps, which is useful reproducibility evidence. It does not establish compiler correctness, HIA memory-model soundness, privileged-instruction safety, complete instruction semantics, or the absence of unsound lowering. These require independent semantic tests, adversarial negative tests, differential execution, and a reviewable compiler trust boundary.

### 5. Whole-system behavior

The pending gates explicitly include boot platforms, memory management, scheduling/processes, VFS/filesystems, block storage, networking, drivers/platforms, security/isolation, concurrency/ordering, upstream tests, and whole-system workloads. A single fixed init process, one BSP, bounded resident files, or a narrow PC/Q35 campaign cannot satisfy general Linux behavior, SMP, device coverage, or workload compatibility.

## Required closure protocol

For each source obligation and gate:

1. Identify the exact pinned upstream source/behavior and its candidate HIA implementation.
2. Bind the implementation to the exact candidate source digest and compiler/toolchain lock.
3. Build from a clean, reproducible environment; retain the exact image, map, object identities, and logs.
4. Run positive, negative, fault-injection, concurrency, and differential tests against the pinned Linux reference where applicable.
5. Have an independent checker validate raw evidence rather than trusting a receipt's self-declared PASS.
6. Recompute the whole-candidate digest after every source change; invalidate and rerun evidence whose inputs changed.
7. Close the gate only when all obligations in its scope are independently reviewed. Never edit status fields to manufacture closure.

## Work boundary for this audit commit

This commit adds an audit record only. It does not modify kernel implementation, alter the closure manifest, waive any gate, or claim that the rewrite is complete. The next engineering work should begin with the highest-leverage blockers: complete and reconcile the pinned source inventory, make the HIA/non-HIA execution boundary explicit, and build an independently verifiable per-source/per-syscall evidence pipeline. Then implementation can proceed in parallel by subsystem without losing whole-candidate reproducibility.
