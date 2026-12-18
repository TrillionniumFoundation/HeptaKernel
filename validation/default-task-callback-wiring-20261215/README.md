# Default callback and two-context wiring: exact source review

**Status: READ_ONLY_INTEGRATION_DESIGN.** This record specifies a possible implementation boundary. It does not add an assembly adapter, HIA function, hardware witness, allocation, page-table publication, native execution, or guest run.

The reviewed ordinary owner is commit [3d70dfd59ad4ea0de20dc4e98c65f26bd525a01a](https://github.com/TrillionniumFoundation/HeptaKernel/commit/3d70dfd59ad4ea0de20dc4e98c65f26bd525a01a). Its retained compile evidence is [7b5c46536c90e1ef8e8b7360ede46994aabf6a6b](https://github.com/TrillionniumFoundation/HeptaKernel/commit/7b5c46536c90e1ef8e8b7360ede46994aabf6a6b). The original default callback and provider sources are pinned to [4ae54efdf34ccb95401f1f1810d31331fe3efb00](https://github.com/TrillionniumFoundation/HeptaKernel/commit/4ae54efdf34ccb95401f1f1810d31331fe3efb00). The earlier boundary record is [8ae2fc74f8138face518570ae5cb8c7f44c49454](https://github.com/TrillionniumFoundation/HeptaKernel/commit/8ae2fc74f8138face518570ae5cb8c7f44c49454).

The companion source-identities.json identifies 31 complete files, 1,045,435 UTF-8 bytes and 26 exact HIA function bodies. Each file has its repository, fixed revision, Git blob, byte count and SHA-256. report.json distinguishes source facts, proposed contracts and remaining qualification. Hashing and reading source text created no compiler, subject or guest execution.

## What is reusable now

The retained component compile run 49445192540 / job 152204420191 succeeded. Its graph has three original objects, sixteen metadata records and four external relocations under capacity24. Seven new public entries coexist with five original provider exports. The largest measured export is native_default_task_dispatch: C=16,584 bytes, giving 3×(8+C)+4,096=53,872 under the unchanged65,536 standalone reservation. This is compile/structure/standalone-stack evidence only; the retained report gives zero component calls and zero guests. It does not measure a complete callback, task switch or default lifecycle.

Define A as protected authority1408, H as protected hardware-witness112, Q as immutable configuration256, F as two initial frame160 values, C0/C1 as distinct context122880 roots, P as a supervisor alias of the parent's data page4096, and R as original runtime512. T denotes the actual syscall-stack top. These symbols are required physical bindings, not addresses supplied by a user.

| Existing owner export | Exact public arguments | Meaning of a successful result |
| --- | --- | --- |
| native_default_task_init | read Q256, read F320, mut A1408 | Full u64 zero after initialization |
| native_default_task_capture | read raw160, read H112, mut A1408 | Full u64 zero, protected action6 |
| native_default_task_dispatch | mut A1408, mut P4096 | Full u64 zero; A+56 selects the action |
| native_default_task_cleanup_finish | read process32, mut A1408, original bridge u32 | Full zero only after matching successful original cleanup |
| native_default_task_wake | mut A1408, mut P4096 | Full zero after child publication and any parent wait completion |
| native_default_task_selected_frame | mut A1408 | Exact A+320 or A+480; this is an address, not a zero-success status |
| native_default_task_legacy_finish | read raw160, mut A1408, original bridge u32 | Bridge0 and preservation of all152 non-RAX frame bytes |

These source contracts are in default_task_authority.hepta, Git blob a6bf00c1035ed3ca8ed1e2ccb61a2ac8ac0ea644, and its ABI blob8173484f0a66e57944d2404ae2bef18110b6bb98.

## 1. Entry authority and initial frames

The default syscall capture is the original overlay blob01ca84cb1d785294e7f78d435027123f602ff846. It performs the existing SWAPGS/stack transport and pushes RAX,RBX,RCX,RDX,RSI,RDI,RBP,R8 through R15. The resulting raw160 order is:

| Offset | Field |
| --- | --- |
| 0,8,16,24,32,40,48,56 | R15,R14,R13,R12,R11,R10,R9,R8 |
| 64,72,80,88,96,104,112 | RBP,RDI,RSI,RDX,RCX,RBX,RAX |
| 120,128,136,144,152 | RIP,CS,RFLAGS,RSP,SS |

The ABI therefore uses RDI72 and RSI80. It does not inherit the separate task-pair fixture's custom frame ordering. The owner checks CS67,SS59,the admitted text/stack bounds, RFLAGS, and, for a captured syscall, RCX=RIP and R11=RFLAGS. User RSP need not be sixteen-byte aligned within the admitted page; the protected stored frame address does.

The original callback saves six registers and subtracts eight bytes before its first HIA call. At that point raw=T−160 and callback RSP=T−224. Existing callback_observe already records the incoming raw scalar and pre-call RSP in runtime192 and runtime184. A new witness producer may reuse those observations only with exact source/argument/control-flow binding. It must additionally authenticate the actual CR3, TR, TSS.RSP0, IST1, GS bases, visible selectors and flags. Passing H filled with matching ordinary numbers proves no hardware origin.

H is exactly fourteen u64 words: version1, entrykind1, actual CR3, TSS.RSP0=IRQtop, IST1=faulttop, TR32, active kernel GS descriptor, inactive user GS0, FS_BASE0, raw=T−160, callbackRSP=T−224, flags with IF/DF clear and bit1 set, FSselector0, GSselector0. These are read in dt_hardware_valid. A resident protected H root avoids silently changing the callback's stack contract; any extra stack storage would instead require explicit ABI/source and whole-stack changes.

The existing native_disk_init_user_context provider is reusable for the two initial frame values. Its complete object comes from source blob7f0989ec96c25358a83a5104fb25cdef1fbd599f. It takes request80/startup88/cleared output192, validates the exact original ELF and stack receipt, and publishes GS descriptor32 followed by frame160. Startup fixes RSP=0x40002f40,192 published bytes and the original code/stack ranges. The frame's general registers are zero; RIP,CS67,RFLAGS514,RSP,SS59 follow.

Each initial frame therefore needs a separately bound original startup result and cleared output U0 or U1. An exact full-byte transport may form F320 from U0[32:192] and U1[32:192] before init. Recalling the original constructor over a nonempty output is refused. The existing context_start wrapper uses late1280, startup at464/88 and output0/192; its counter/status are1264/1272. Neither two arrays nor two numeric requests establish physical resource provenance.

Only the separately bound common resident GS descriptor is installed for the cooperative one-BSP entry path. Producing a second descriptor inside U1 does not create a second active kernel GS authority. Zero user bases/selectors required by this owner must have actual initialization and preservation evidence; they cannot be inferred from the existing user program or TLS103 source.

## 2. Precise callback order

The original assembly is blob6624ab550e46b3db95960b7dcfda7b535c8352c4. Its existing labels identify the insertion boundaries:

1. Keep the original capture and callback-observe admission. Produce and authenticate H, then call capture before any NONBLOCK projection or legacy provider.
2. On capture success, latch the source slot and Csrc from protected A resources. Do this before dispatch, because dispatch may choose a different destination.
3. Call dispatch(A1408,P4096). Treat its u64 result as admission; inspect protected A+56 only after zero. Direct owner actions do not begin a NONBLOCK transaction.
4. Only action8 (delegate) and action3 (cleanup) enter the existing nonblock_begin_arguments_site, bridge_arguments_site and nonblock_end_arguments_site sequence. All three calls use the same latched Csrc.
5. Save the original bridge u32 independently across NONBLOCK end. Check the entire u64 end result against the admitted zero-extended bridge result; an integrity −5 must not be truncated or mistaken for the original bridge.
6. For delegate8, call legacy_finish only after end. It requires original bridge0 and exact preservation of every non-RAX byte, then copies the Linux RAX result into the protected frame and settles.
7. For cleanup3, call cleanup_finish(Csrc+79280,32,A1408,original_bridge_u32) only after end. A child publication then requires wake. A parent stop takes the original global exit publisher/halt only after the source owner has admitted the terminal state.
8. For settled action0/1, call selected_frame and require the full returned scalar to equal the exact protected frame address for the selected record. Admit the destination hardware/mappings, complete the actual handoff, call original callback_finish(selected160,R512,selected), check full zero, and restore selected into architectural RAX.

The original callback_finish_guard_return unconditionally reloads captured_frame into RAX. That is the concrete return-selection point which needs a versioned binding. The unchanged callback_finisher publishes observations and returns status0; it does not return the selected frame. Its last scalar is opaque. Reusing the old reload would resume the source task after a successful selection.

The capture wrapper already validates the frame selected by callback RAX and restores from that address; it does not require equality with the incoming raw address. Thus protected A+320/A+480 can be the source of the final frame, provided the new whole-image proof admits their physical ownership, mapping, exact shape and provenance. Preserve all original frame validation and six-register/eight-byte callback unwind. Do not overwrite captured_frame to make an old proof appear applicable.

## 3. Cleanup, zombie and reap causality

The original frame bridge blob708348358e4854bbc9d9db8bd04e4dc107337e72 routes exit/exit_group through actual close_range cleanup before publishing process32. Within the full context, the process record is Csrc+79280:

| Word | Required successful cleanup value |
| --- | --- |
| 0 | 1 |
| 8 | Original exit argument masked to low8 |
| 16 | Original exit number masked to low32 |
| 24 | Full cleanup result0 |

Its original bridge result is u32 16 for successful cleanup and18 for failed cleanup. New cleanup_finish checks16 and the complete record. A raw syscall number, raw Linux return, process state word alone, or arbitrary scalar0 cannot authorize terminal publication.

NONBLOCK end must precede this check. nb_finish restores any projected raw argument, reconciles all eight OFD flags, publishes the admitted flag/result if any, clears all96 transaction bytes and only then returns. On bridge0 it also restores the corresponding private saved/packet/owned-open argument. On a nonzero bridge it restores raw and clears/reconciles the transaction without claiming that unproduced private captures exist. Exit has no argument projection, but it still requires this exact completion and lifecycle cleanup.

For a child, the owner first marks EXITING and removes it from the runnable set. After verified cleanup it invokes the unchanged terminal provider, marks ZOMBIE/action4, then wake either completes the pending parent wait and reap or selects an already runnable parent. A pending wait is not a Linux success return. A parent terminal path is admitted only after child reap; it reaches action2 and the original exit_publish then halt. The old unconditional global process_exit branch after bridge16 must not halt on a child exit.

Bridge18 is a fail-stop boundary. The owner has already removed the exiting task from the runnable set; cleanup failure does not publish a successful zombie/reap, does not make the task runnable again, and does not authorize retry. Private effects of the original cleanup or a later refused provider are not rolled back by these functions. No memory release, slot reuse or PID/incarnation allocation is implemented here.

## 4. Two complete contexts and their actual ownership

The original C0 resident root is0x401000/122880. This review assigns no unverified C1 address. Config's arithmetic limit below64MiB is weaker than the actual old VM and usercopy owner constraints.

| Relative interval in each C | Existing role |
| --- | --- |
| 0..40960 | Anonymous VM context, metadata/book and two anonymous PTE pages |
| 40960..53248 | Original PMM work12288 |
| 53248..53312 | Paging header64 |
| 53312..65600 | Original six-frame claim work12288 |
| 65600..65696 | Namespace96 |
| 65696..65920 | VFS packet224 |
| 65920..70112 | Arena4192 |
| 70112..79136 | Canonical VFS state9024 including its extension |
| 79136..79264 | Saved frame-adapter snapshot128 |
| 79264..79280 | Adapter request/result16 |
| 79280..79312 | Process cleanup publication32 |
| 79312..79448 | Owned-open request136 |
| 119040..119104 | NONBLOCK persistent OFD bits64 |
| 119104..119200 | NONBLOCK transaction96 |
| 119200..120224 | Existing TLS103 single-init owner; not a general task registry |

The remainder and intermediate owner regions stay part of the complete122880 root; this table is not a permission to omit them. Each context must have its own exact initialized VFS extension, all existing owner scratch/state and intact tails.

The unchanged usercopy_frame receives raw160, legacy-copy4096 and Csrc122880. Its legacy path borrows the existing VM81920 prefix, whose ordinary VFS path calls the original frame bridge over Csrc+65600/13712. VM and usercopy validation read the context's own addresses; memcpy of C0 leaves invalid self/pool/claim/table bindings in C1.

The original ac_config and uc_owners impose these additional relationships:

- Kernel start=0x100000; aligned kernel end≤0x5df000.
- T24576 is six contiguous page-table pages: PML4 T, PDPT T+4096, kernel PD T+8192, legacy-copy PT T+12288, user PD T+16384, user PT T+20480.
- The anonymous PTE pages are C+32768 and C+36864; pool=C+40960 and claim=C+53312.
- T+24576 and at least C+65600 must fit the admitted kernel extent and obey the old disjointness checks. The new whole-image binder additionally must prove both complete122880 roots and all new private roots resident, supervisor-owned and disjoint from the four stacks.
- The old paging composite request at C+53248 has header64 followed by the original claim. Its copy-page base is a separately owned pair of contiguous physical pages. User VAs0x600000/0x601000 map to those pages. They are not the four data pages in the six-page user claim.
- Both roots must map P to the parent's data0 physical page, with status at offset256, even while child CR3 is current. The child's same virtual data address is not that alias.

There is a specific allocator ownership blocker beyond copying pointers. The unchanged anon_ownership ABI permits exactly the six initial frames plus that context's anonymous ledger. Original user-memory claim begins from pristine pool metadata. Duplicating a PMM/claim root can select the same six physical pages twice; marking other-task pages occupied instead violates the old exact-set guard. Neither is an admissible two-context constructor.

To preserve the old per-context owner unchanged, a future constructor needs two genuinely disjoint admitted pool/claim domains, including authenticated firmware/reservation provenance and a complete physical exclusion proof. A bounded partition of admitted arenas with real bootstrap exclusions is a possible design direction, not an implemented or qualified path in this review. If that cannot satisfy the old producer inputs and exact-set contract, a separately versioned global ownership contract is required. Do not relabel pages as old anonymous mappings, compress a ledger to evade virtual/PTE checks, or treat ordinary metadata as physical allocation.

## 5. Actual destination handoff

The existing original CR3 terminal source blob19c9236659a68fad9a56e045cdeebc6feed4d949 takes expected_current,candidate,physical_bits. It checks IF0, valid width/alignment/range and current CR3 before writing. The retained activation qualification binds same-root reload with physical_bits32. Reusing its whole object for a different root is an implementation candidate, not a previously qualified switch.

A new exact handoff must bind current/source and selected/destination records, actual CR3 before and after, and both mappings of the currently executing code, callback stack, all four reserved stacks, authority/config/witness, both contexts, GDT/TSS/GS and parent status alias. Keep the original no-PCID/no-flush assumptions. The full destination mapping must exist before the write.

A one-BSP cooperative implementation may retain a common kernel GS descriptor, syscall/IRQ/fault stacks and TSS only with those identical mappings and actual initial installation. TSS activation is one-time: the old available-to-busy transition does not permit another LTR on every switch. TSS.RSP0 and IST1 still need actual entry and return binding.

The source owner admits only zero user FS/GS bases and zero visible FS/GS selectors. The TLS103 owner instead binds a fixed init identity and its own pending/cache lifecycle. Its timer is not a general scheduler. Leaving that singleton unchanged and calling the result a dual-task TLS implementation is unsupported. A narrow zero-TLS cooperative integration must state its restrictions and preserve all prior qualification claims separately; combining it with TLS103 needs explicit per-task lifecycle and IRQ-owner integration.

The original timer has no CR3/context selector. A non-scheduling IRQ path is potentially reusable only after both-root mappings and its exact state/GS assumptions are re-proved. PIT-driven task switching, nested IRQ/NMI handling and asynchronous observation of partial owner state are not supplied by this design.

## 6. Mandatory whole-image proof and next implementation unit

Keep every original native object, metadata section and source identity. Add the owner and original wait/terminal dependencies with real import admission; do not infer an object count or weaken the old capacity24 gate. Prove all complete loaded text in both ELF images and the sealed original source/object custody.

The callback binding must cover the trusted H producer, source slot and latched Csrc, every exact argument and full-width status, begin→bridge→end, process32 provenance, child wake versus parent halt, selected-frame address, actual architectural handoff, finisher status and final selected RAX restoration. It must preserve the original frame guards, original cleanup, original register unwind and complete source-context observations.

Retain boot65536, fault16384, syscall262144 and IRQ262144 with the same3×+4096 policy. Existing syscall debt is160 captured bytes+8 callback return+56 callback saves/alignment=224 before another call. Every added stack save/local allocation must be measured from actual code. Sequential owner/provider paths contribute a maximum of actual debt+8+the complete transitive callee bound, not a sum of unrelated sequential peaks. Architecture changes, selected-frame roots and fail-stop paths need their own exact bounds. The standalone16584 result is not the new whole-image maximum.

The next implementation unit can therefore be the explicit entry/context-selection/selected-return adapter plus its physical and whole-image bindings, **after** the paired resource constructor and PMM/claim provenance are specified. It should reuse the seven compiled entries and complete original providers. It need not create another private plan which claims execution from a scalar result.

A future qualification must distinguish ordinary owner behavior, actual hardware witness, both task resources, returned frame, wait/exit wake, complete stacks and unchanged provider regression evidence. This record supplies only the source-level contract. No default wait4, two-task exit/reap, CR3 switch, TLS task switch, PIT scheduling or full Linux acceptance is granted.
