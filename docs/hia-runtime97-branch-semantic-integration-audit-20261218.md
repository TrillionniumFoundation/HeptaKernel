# Runtime97 branch semantics and execution-closure audit

## Scope

This is a read-only source-integration audit. It compares frozen runtime97 backend bytes (manifest Git blob `58ebbb5346f87b1d162fade788ddd1d7624c1cb7`, base commit `f0665c86b066403a75f33e584107eb8c087aa03b`) with wait-observe commit `e6627d5dd3b84d383c7e27587157c85d6e0fe327` and task-pool-pair commit `aefbc213500a22e98a53578fccb6155ffef02c23`. The compared integration draft tree is `b36be63a07992e86c798c809a91d9a395d29caf4`. The frozen58-source integration was subsequently published at commit `61aaef44a4035141cdaa0827238610fbf999b045`, tree `e1754d7fe9077f6a8a35b89ea1725551a9710849`; the earlier comparison identity remains recorded. No native, guest, merge, or runtime qualification is granted by this audit. Exact source identities and observed evidence gaps accompany this document in [semantic-source-identities.json](../validation/runtime97-branch-semantic-audit-20261218/semantic-source-identities.json).

Preserve the runtime95 descriptor owner, invoke the runtime96 and runtime97 preparation owners once each, and reuse existing task/TLS/wait implementations with fresh final-image evidence. Moving more observation fields is separate from connecting actual selected-task exit, wait, copyout, and reap behavior.

## Overlapping boot owners

| Behavior | Frozen runtime95–97 owner | Existing e662 implementation | Integration decision |
| --- | --- | --- | --- |
| Descriptor construction, count, status | descriptor_start(request2128, tables-and-observation4216, gdt72) | descriptor_tables(request2128, tables4200, gdt72), surrounded by two boot_observe calls | Keep the95 aggregate owner and layout. Replacing it with the old4200 path would discard its joint authority; calling both duplicates observations. |
| Device initialization and phase3/snapshot count | device_prepare(runtime512, device256) | storage_prepare(context256, runtime512) | Equivalent behavior, reversed parameter order. Keep96 and its external-RAM proof; do not substitute arguments by purpose alone. |
| Phase4/import count after snapshot success | import_prepare(runtime512) | boot_progress(runtime512, event4) | Both write phase16=4 and increment count56 with wrapping. Choose one owner, retaining the original snapshot guard and import transport. |
| Memory phase2 | Residual assembly publication | boot_progress(event2) | Existing reusable ordinary component; observation migration alone. |
| User-entry phase11/count104 and unexpected-return phase14 | Residual assembly publications | boot_progress(event11/event14) | Reuse the existing semantics if selected. Event14 returns1 before fatal handling. |
| Loader-alias/timer count and status | Assembly around their original privileged calls | boot_observe(view16,event0/event1,value) around the same providers | Ordinary observation helpers do not own the privileged call sequence. |
| Captured boot RSP | Existing exact capture/stack proof | boot_observe(runtime512,event2,rsp), writing offset232 | Any replacement must rebind the capture point and actual stack paths. |

These statements follow the exact [e662 assembly](https://github.com/TrillionniumFoundation/HeptaKernel/blob/e6627d5dd3b84d383c7e27587157c85d6e0fe327/arch/x86_64/disk_init_boot.S), [storage_prepare](https://github.com/TrillionniumFoundation/HeptaKernel/blob/e6627d5dd3b84d383c7e27587157c85d6e0fe327/src/disk_init_storage_prepare.hepta), [boot_progress](https://github.com/TrillionniumFoundation/HeptaKernel/blob/e6627d5dd3b84d383c7e27587157c85d6e0fe327/src/disk_init_boot_progress.hepta), and [boot_observe](https://github.com/TrillionniumFoundation/HeptaKernel/blob/e6627d5dd3b84d383c7e27587157c85d6e0fe327/src/disk_init_boot_observe.hepta). Branch numbering is not a reason to replace either side's accepted obligations.

## Compiler and import boundaries

Released bootcall.v1 admits only IDT activation, TSS activation, CR3 reload, PIC mask-all, and stop-report. It does not admit loader-alias-retire, timer-start, or a buffer-address conversion. Ordinary boot_progress/boot_observe need no new producer. Owning the full privileged loader/timer call requires a separately versioned and qualified profile; do not edit the released allowlist. Loader ownership includes request320/tables24576/receipt64 and actual page-table authority. Timer ownership includes state256/GS descriptor32/IRQ stack262144 and the actual IF/DF/GS/PIC/PIT obligations. The user-frame entry is a nonreturning terminal, so its control-flow contract cannot be reduced to another ordinary u64-returning import. [bootcall contract](https://github.com/TrillionniumFoundation/HeptaKernel/blob/f0665c86b066403a75f33e584107eb8c087aa03b/tools/bootcall_contract.py)

For task/wait routing, the released VM/user/anon-call profiles already allow nonprivileged static imports. Their exact-name lists constrain imports with privilege bit16. The structural binders require ordinary targets to retain contract1 and matching parameter, result, effect, and register-word fields. A normal-step import with three views uses six machine words and fits the existing rule. This is not a general mixed-profile native-prelink proof. [VM overlay](https://github.com/TrillionniumFoundation/HeptaKernel/blob/f0665c86b066403a75f33e584107eb8c087aa03b/tools/hia_vm_views_overlay.py) [user contract](https://github.com/TrillionniumFoundation/HeptaKernel/blob/f0665c86b066403a75f33e584107eb8c087aa03b/tools/userviews_contract.py)

The current usercopy_frame export is userviews.v1 with raw160/user4096/context122880: already three views and six words. A fourth authority view would require eight words and be rejected. Existing default-task capture/dispatch/selected-frame APIs can instead be called separately within their existing six-word limits; alternatively, a versioned frame/context layout must prove complete, disjoint authority before adding a normal-step import inside the existing frame owner. The latter replaces the complete caller object, metadata, relocation inventory, provider composition, and stack proof; it cannot claim all97 predecessor objects unchanged. [frame builder](https://github.com/TrillionniumFoundation/HeptaKernel/blob/f0665c86b066403a75f33e584107eb8c087aa03b/tests/disk_init_usercopy_frame_build_support.py) [register-lane rule](https://github.com/TrillionniumFoundation/HeptaKernel/blob/f0665c86b066403a75f33e584107eb8c087aa03b/tools/hia_link_views_overlay.py)

A disjoint ordinary owner cannot import the privileged usercopy_frame. A new userviews wrapper also cannot import that whole frame by name: its released privileged imports are only the usercopy terminal and vm_frame. Keep those gates unchanged. Ordinary wait imports can be added inside the existing appropriate caller with explicit source/ABI and full-object rebinding; an unsupported privileged composition needs its own producer contract. [user-view overlay](https://github.com/TrillionniumFoundation/HeptaKernel/blob/f0665c86b066403a75f33e584107eb8c087aa03b/tools/hia_user_views_overlay.py)

## Real default routing in e662

TLS is already connected through tls_active_gs, tls_authorize, and tls_frame. Disposition0 reaches callback-finish,1 reaches the original bridge, and2/3 perform owned/legacy GET copyout before callback-finish. Preserve and requalify that existing implementation rather than writing an equivalent replacement.

The ordinary bridge still invokes native_disk_init_usercopy_frame. Its original u32 disposition16 reaches process_exit, then exit publication and halt. The branch's usercopy_frame, VM-frame, and VFS-frame bridge are unchanged from the baseline objects and do not import the new wait/default-task authority. Thus the presence of normal-step sources does not connect default syscall61 or247 on this exact path. This does not deny the separate task-pair guest implementation on another branch. [e662 production assembly](https://github.com/TrillionniumFoundation/HeptaKernel/blob/e6627d5dd3b84d383c7e27587157c85d6e0fe327/arch/x86_64/disk_init_boot.S)

## Existing wait components and evidence limits

| Component | Existing ordinary signature | Composition and evidence scope |
| --- | --- | --- |
| wait4 normal-step | readbuf64, mutbuf128, mutbuf640 -> u64 | Source expectation:3 complete objects,10 records,3 external calls,7 exports. This audit has not accepted a complete native/host original. |
| waitid normal-step | readbuf64, mutbuf128, mutbuf544 -> u64 | Historical summary records3 objects/11 records/4 calls,3215 host entries and standalone required stack42496. Default/runtime qualification remains false. |
| waitid normal-siginfo-step | readbuf96, mutbuf128, mutbuf1088 -> u64 | Source expectation:5 objects/15 records/6 calls/9 exports. Private ledger and siginfo composition; no real user pointer. |
| Normal siginfo formatter | readbuf32, readbuf128, mutbuf128 -> u64 | Six LP64 u32 fields, preserving the other104 bytes. Component status and planned Linux return are distinct. |

All use disjoint.v1. Exact contracts are [wait4](https://github.com/TrillionniumFoundation/HeptaKernel/blob/e6627d5dd3b84d383c7e27587157c85d6e0fe327/compatibility/task-wait4-normal-step-abi.json), [waitid](https://github.com/TrillionniumFoundation/HeptaKernel/blob/e6627d5dd3b84d383c7e27587157c85d6e0fe327/compatibility/task-waitid-normal-step-abi.json), [normal-siginfo composition](https://github.com/TrillionniumFoundation/HeptaKernel/blob/e6627d5dd3b84d383c7e27587157c85d6e0fe327/compatibility/task-waitid-normal-siginfo-step-abi.json), and [formatter](https://github.com/TrillionniumFoundation/HeptaKernel/blob/e6627d5dd3b84d383c7e27587157c85d6e0fe327/compatibility/task-waitid-siginfo-normal-abi.json).

The readable [historical waitid summary](https://api.github.com/repos/TrillionniumFoundation/HeptaKernel/git/blobs/ed38fc0a5d32e7697dbaba5466691605d9f0675b) describes an isolated3050-file source copy and host/saved success. Its referenced129049-byte host-report blob bd4202c5e96ef559d5e88bc385ddb912b0f84f82 returned404 in this audit. That is an unresolved original-evidence gap: summary presence does not permit complete-observation acceptance or qualification transfer. The exact e662 HEAD push-run query returned zero rows; this is not a claim about every historical workflow run.

## Complete provider versions

The e662 terminal/wait provider has five exports, including wait_observe, with source SHA256324dac6112cd2663664f009e821ac5b874db9b4283a807c8f185a32d5d02ba3c. The normal-step builders pin that complete provider. The aefbc task/default authority contracts still pin the four-export object dbbb8256df53978a8441a05b6fbc0699e6124ec41ec6467de9023ae6961c6ffb.

Shared export names do not make those complete objects interchangeable. Select an exact provider version, preserve both histories, and requalify the composition. Do not cherry-pick only a normal-step caller, link duplicate global exports, silently substitute the old provider, or retain an unchanged-object claim after upgrading it. Complete exports, all metadata records, original text, relocation targets, ABI declarations, author/source pins, builders, host/saved verifiers, and every reachable stack graph must agree. [default-task authority ABI](https://github.com/TrillionniumFoundation/HeptaKernel/blob/aefbc213500a22e98a53578fccb6155ffef02c23/compatibility/default-task-authority-abi.json)

## Existing default-task protocol to preserve

The aefbc source already handles low32 syscall39/186/110/24/61/60/231. Other numbers, including247, delegate through action8. Capture must precede dispatch. Exit first removes runnable permission and publishes EXITING/action3, then requests the original FD cleanup. cleanup_finish accepts only the original u32 bridge16 and process32 exactly(state1, saved argument low8, saved syscall low32=60/231, cleanup0). Child terminal publication leaves zombie/action4; wake then replans an armed parent wait, consumes once, copies at most four status bytes, and selects the saved parent continuation. An unarmed parent leaves the child event waitable. PENDING has saved the parent's continuation and selected the child without inventing a completed Linux return. [Existing owner source](https://github.com/TrillionniumFoundation/HeptaKernel/blob/aefbc213500a22e98a53578fccb6155ffef02c23/src/default_task_authority.hepta)

The current scope is statusNULL or the fixed user-data+256 address, rusageNULL, and zero user FS/GS bases/selectors. It has no247/WNOWAIT route or general user-pointer copyout contract. Its hardware witness binds raw_frame=syscall_stack_top-160 and callback_rsp=syscall_stack_top-224. Ordinary capture success is conditional on those values having been produced by actual protected hardware capture. Nonzero TLS state from the e662 family cannot be silently substituted into this zero-TLS contract. [Authority ABI](https://github.com/TrillionniumFoundation/HeptaKernel/blob/aefbc213500a22e98a53578fccb6155ffef02c23/compatibility/default-task-authority-abi.json)

Its1408-byte authority contains ledger128 at640, raw-wait request64 at768, raw-planner workspace352 at832, then terminal request/reply and resource bindings. That352-byte scratch is not sufficient for normal-step workspace640/544 or the1088-byte siginfo composition. The second4096-byte dispatch root is the actual parent status page, not private scratch. A new composition needs an explicitly declared, exclusive private extent and updated complete layout/shape/physical proofs; overlapping resource bindings or using the parent output page as hidden workspace is invalid.

## Next substantive execution closure

Reuse the existing default-task init/capture/dispatch/cleanup-finish/wake/selected-frame/legacy-finish interfaces: authority1408, parent-status-page4096, frame160, and hardware-witness112. Use the existing pair guest template and its limitations as an input to integration, not as qualification for the current disk image. [authority ABI](https://github.com/TrillionniumFoundation/HeptaKernel/blob/aefbc213500a22e98a53578fccb6155ffef02c23/compatibility/default-task-authority-abi.json) [pair guest ABI](https://github.com/TrillionniumFoundation/HeptaKernel/blob/aefbc213500a22e98a53578fccb6155ffef02c23/compatibility/task-pair-normal-guest-abi.json)

A concrete normal-exit/wait closure needs:

1. Two independently admitted task resources and a protected ledger. Current task, parent/child handles, incarnation/epoch, PID and UID must come from actual authority, not supplied request assertions.
2. Actual frame, CR3, TSS/GS and kernel-stack witnesses bound to the selected record. Child exit publishes one normal event, handles resources actually owned by that task, and selects the saved parent continuation instead of halting the machine.
3. Real61/247 routing through the existing wait/formatter providers, correct WNOHANG/WNOWAIT, one consume followed by ECHILD, and an actual block/wake obligation for BLOCK_PENDING.
4. Copyout to the selected parent's admitted physical mapping. Under the child CR3, an equal virtual address may name the child's backing; a convenient ordinary host buffer is not a parent-user-page proof.
5. Whole-image boot/fault/syscall/IRQ stack remeasurement under the unchanged3x+4096 policies and capacities.
6. Saved same-image parent->child->exit->parent->wait observations, actual status bytes, repeated wait semantics, independent resources, and regressions for the retained VFS/TLS/VM paths.

The existing pool-pair ABI uses boot16384/work53504/pair49408 and a planned3-object/6-record/2-call graph. It explicitly says old pool/claim/anon/VM/usercopy consumers are incompatible with the new per-domain layout. Versioned consumers, two real page tables/contexts/copy pages, and selected continuations remain concrete integration obligations. Model interval ownership does not establish physical zeroing or mapping. [pool-pair ABI](https://github.com/TrillionniumFoundation/HeptaKernel/blob/aefbc213500a22e98a53578fccb6155ffef02c23/compatibility/default-task-pool-pair-abi.json)

## Linux reap and copyout ordering

The complete fixed Linux kernel/exit.c was read at commit7595a62d45ee1a2297eafa5f2ef5d0a45142d84d, Git blob25a68e1a960529dbeb2dd3f966d81a21f8fe1399. Consuming wait first acquires the zombie's terminal transition; wait4 then copies status, followed by the wrapper's rusage copy. A later EFAULT does not undo consumption. WNOWAIT preserves the event. Successful waitid copies rusage before its six siginfo fields. A nonpositive kernel_waitid return can still reach nonNULL infop writes; component refusal cannot be used to infer syscall output side effects. [Pinned Linux primary source](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/exit.c)

Do not invent an all-copyout-before-reap transaction. Bind each error, nullable output, accounting and siginfo order to the fixed source and ordinary functional oracle. Existing normal-step contracts accept complete ordinary buffers, not real user pointers.

## Remaining whole-Linux scope

The exact baseline coverage ledger contains422 syscalls:39 IN_PROGRESS and383 NOT_IMPLEMENTED. That describes this ledger, not every implementation on624 repository branches. A two-task normal exit/wait closure advances actual execution but does not close general fork/clone, scheduler/preemption/SMP, signals, exec replacement, FD/resource-sharing and reclamation, namespaces, or the remaining syscall families. Full Linux acceptance remains HOLD.
