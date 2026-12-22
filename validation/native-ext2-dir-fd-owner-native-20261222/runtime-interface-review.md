# Directory FD owner: CPL3 and default-runtime integration review

This is a source and ABI review, not a new runtime qualification. The reviewed
original runtime sources are pinned by source-manifest-final.json to their complete
Git blobs at b38e7ee4dbb63b6e0555b5025f8295b2cdd8eb70. The Git comparison through
e7194b7ebfd405af871f9563e23d3be7c36347b8 leaves these original paths unchanged;
the intervening wait4 implementation adds a separate route. This review made
zero native compilations, native calls, or guest boots.

The additive owner under review is the 1,336,192-byte-context component whose
HIA source SHA-256 is
28cb78b83d0f020e17fbaf108df9c7fdcff9a3e0235a1af0d893d5cad32a6700.
Its standalone native qualification is a separate campaign. Its success does
not qualify a CPL3 syscall route or the default image.

## 1. Actual existing call chain

| Boundary | Exact existing contract | Source location |
| --- | --- | --- |
| Machine entry | native_disk_init_syscall_start installs native_syscall_capture and syscall_callback | src/disk_init_syscall_start.hepta; tests/fixtures/disk_init_getcwd_owned_current_boot.S |
| Captured frame | 160 bytes; rax at 112, rdi/fd at 72, rsi/output address at 80, rdx/count at 88 | src/disk_init_getcwd_owned_frame.hepta, uc_frame_adapter |
| Callback observation | native_disk_init_callback_observe records the real incoming frame and callback RSP | boot fixture, callback_observe_arguments_site |
| Current102 bridge | native_disk_init_getcwd_owned_frame(raw:mutbuf, user:mutbuf, context:mutbuf), exact lengths 160/4096/122880, result u32 | owned-frame source; compatibility/disk-init-getcwd-owned-frame-abi.json |
| Unselected syscall | getcwd_owned_retained_frame, legacy block, borrows context[0:81920] and calls native_disk_init_vm_frame | owned-frame source |
| VM unselected syscall | native_disk_init_vm_frame selects only 9/10/11 for its VM path; ordinary borrows context[65600:79312] | src/disk_init_vm_frame.hepta |
| Ordinary VFS bridge | native_vfs_frame_bridge receives raw160/user 4096/context13712; resident bridge calls native_linux_vfs_dispatch with packet224/arena4192/state9024 | src/x86_vfs_frame_bridge.hepta |
| Number217 today | native_linux_vfs_dispatch has no 217 branch and reaches unsupported (-ENOSYS) | src/x86_linux_vfs_dispatch.hepta |
| Return | native_disk_init_callback_dispatch consumes the u32 bridge status; raw-frame rax publication is separate | src/disk_init_callback_dispatch.hepta; boot fixture |

The separate current103 root-stat caller preserves this route for non-stat
numbers. Its new ordinary branch selects 4/6, so it does not establish a
getdents64 route either.

A new caller must preserve the original full raw-frame admission: CS=67,
SS=59, permitted RIP/RSP range, RFLAGS masks, RCX=RIP, R11=RFLAGS, and the
four-word process-state guard. Merely copying fd/count out of the raw frame
would bypass that admission. The owner consumes a normalized full-width
syscall number; architectural number normalization remains the outer caller's
job. fd/count are low32, while the user destination remains a full-width
address.

## 2. Existing storage that must retain its meaning

Offsets below are relative to system_context. The whole existing root is
122,880 bytes and remains inside the resident writable image.

| Region | Offset | Bytes | Required role |
| --- | ---: | ---: | --- |
| VM, PMM, claim and paging ownership prefix | 0 | 65,600 | Exact input to the original usercopy planner/terminal |
| Namespace | 65,600 | 96 | Existing path namespace |
| VFS packet | 65,696 | 224 | Existing normalized request |
| VFS arena | 65,920 | 4,192 | Legacy arena; owned stage is a separate overlay below |
| Existing copy stage | 66,016 | 4,096 | Suitable source root for checked copyout |
| Existing VFS state | 70,112 | 9,024 | Canonical 8,992 bytes plus separate 32-byte exec pin |
| Saved registers | 79,136 | 128 | Captured saved-register layout |
| Adapter request | 79,264 | 16 | Original capture/result operation |
| Process state | 79,280 | 32 | Original lifecycle guard |
| Scalar request | 79,312 | 136 | Existing owned-I/O request |
| Copy request | 79,448 | 64 | Original planner request |
| Copy plan | 79,512 | 192 | Original planner result |

The owned copy stage is the exact view used by the existing owned caller. It
occupies different offsets from the legacy arena's payload/reply layout, so
these scratch uses must remain phase-exclusive; the new perimeter must not
expect an old arena reply to survive its output copy.

The new directory owner has its own canonical 8,992-byte region at offset704,
typed OFD rows, and complete mirror. It does not automatically own the old
state at system_context+70112. Default integration needs one explicit
authoritative FD graph and a proven transaction/lifetime protocol between
these roots. Copying both once and then allowing either to mutate would be
incorrect.

The owner's mirror detects observable current-byte disagreement. It cannot
prove that an old allocator was never called, or detect every close/reopen ABA
that restores the same bytes. The integration prerequisite remains exclusive
custody and routing of every relevant state change through the new owner or
an explicitly bound outer transaction.

## 3. Exact usercopy restriction

The active original interfaces are:

- native_disk_init_usercopy_plan(request:readbuf64, owners:readbuf65600,
  plan:mutbuf192) -> u64, ordinary disjoint profile.
- native_disk_init_usercopy(plan:readbuf192, owners:readbuf65600,
  stage:mutbuf 4096) -> u64, the exact allowed privileged User-view terminal.

These are the original plan-v1 interfaces, not the separate shared-plan-v2
candidate. The planner admits at most 4096 bytes and publishes the maximal
permitted prefix in at most two page segments. It checks the full ordinary
owner/config/claim/state and active anonymous-table snapshot. The transfer
terminal separately checks actual CR3, mode, selected owners/PTEs, generation
and segment continuity before the first data write.

src/disk_init_usercopy_transfer.hepta::av_numeric admits complete kernel roots
only within [0x100000,0x5df000). ut_context additionally requires plan, owners,
stage and table extents to fit the declared kernel_end and be appropriately
disjoint. The stage must be 4-byte aligned, owners page aligned, and plan
8-byte aligned. IF and DF must be clear.

Consequently the owner workspace proposed below cannot itself supply the
terminal's stage, owners, or plan. The suitable unchanged source stage is
system_context+66016. native_ext2_dir_fd_dispatch already takes its output as
a separate third root, so an ordinary outer invocation can use that stage
while retaining the owner's private internal staged output in the external
workspace. This avoids widening the privileged terminal's address contract.

A full returned prefix is copied, or an ordinary terminal refusal occurs
before its first store, under the stated exclusive stable-mapping
preconditions. There is no page-fault recovery or general rollback promise.
An enumeration return and a checked-copyout return must be separately
recorded and checked; they are not interchangeable success conditions.

## 4. Physical extent proposal and the old 1MiB boundary

The old default-task workspace is a separate component; it is not implicitly
part of current102's resident roots.

| Quantity | Old contract | New arithmetic proposal |
| --- | --- | --- |
| Payload start | 0x620000 | 0x620000 |
| Logical owner bytes | Not this owner | 1,336,192 (0x146380) |
| Mapped payload pages | 256 | 327 |
| Page-rounded payload bytes | 1,048,576 | 1,339,392 (0x147000) |
| Payload end, exclusive | 0x720000 | 0x767000 |
| Lower absent guard | 0x61f000..0x620000 | Same |
| Upper absent guard | 0x720000..0x721000 | 0x767000..0x768000 |
| Whole reservation including guards | 258 pages | 329 pages |
| Low-copy-PT payload indices | [32,288) | [32,359) |
| Guard indices | 31,288 | 31,359 |
| Global six-table payload word indices | [1568,1824) | [1568,1895) |
| Global guard words | 1567,1824 | 1567,1895 |

The proposed logical context ends at 0x766380. Its last mapped page has3200
remaining bytes, which need an explicit preserved/zeroed padding contract.
The upper reservation end 0x768000 remains below the existing snapshot lower
guard 0x7ff000. The immutable disk snapshot is 0x800000..0xc00000, with its
reservation ending0xc01000. The ordinary PMM pool starts0xc01000. Arithmetic
non-overlap does not establish RAM availability, ownership, mapping or a lease.

The exact existing mechanisms are:

1. src/default_task_workspace_memory.hepta and its ABI admit the old fixed
   interval from the original boot/E820/module/reservation sources. Its
   request/record obligations cannot silently authorize the larger interval.
2. src/disk_init_workspace_claim.hepta calls that admission, zeros the whole
   exact 1MiB payload, and publishes retained state last. It rejects reentry.
   Its actual payload backing and exclusive BSP ownership are caller
   preconditions.
3. src/default_task_workspace_mapping.hepta checks full proposed roots and
   RAM admission, adding exactly 256 supervisor-writable NX leaves with flags
   0x8000000000000003 while retaining guards and all unrelated entries.
4. src/default_task_workspace_activation.hepta is the separate physical
   terminal. It checks the current CR3 and all 3072 table words, installs only
   its 256 allowed leaves with CAS, rolls back its installed prefix on refusal,
   and reloads/readbacks CR3. It requires the loader aliases already absent.
   It does not allocate/zero memory or grant a task lease.
5. The separate retirement/domain-owner contracts establish additional
   lifetime obligations; their existing fixed geometry is not automatically
   applicable to the 327-page proposal.

A range-specific additive derivation would therefore have to bind the changed
RAM/reservation request, rounded zero/retain extent, full mapping checks,
activation loops/guards, and any chosen retirement protocol. The exact old
source inverse must account for every changed constant and symbol. No such
derivation or real mapping execution was performed by this review.

The current boot fixture initially creates a supervisor 1GiB identity map.
Before native_disk_init_paging_start, a future admitted, exclusively owned
range can therefore have a deliberate zero/retain phase while that mapping
still exists. After loader_alias_retire_guard_return, an explicitly admitted
new activation can install the new supervisor leaves before user entry.
These are candidate placement points, not authorization to access RAM before
the E820/reservation check. The original paging-activate wrapper only
sequences CR3 reload and PIC masking; it does not replace the new full
workspace mapping/activation proof.

The current resident rule still requires kernel_end<0x5df000 and writable
PT_LOAD at or above 0x400000. Simply adding 1.3MiB to kernel BSS or enlarging an
old view would invalidate the existing physical/loaded-text proof.

## 5. Six-register-word perimeter

compatibility/hia-link-disjoint-toolchain-lock.json states that each scalar
uses one register word and each view two, with a total maximum of six.
tools/userviews_contract.py::inspect_object enforces the same maximum.
The User-view overlay admits only the exact privileged import names
native_disk_init_usercopy and native_disk_init_vm_frame with their existing
signatures; it does not admit arbitrary new privileged routers.

Thus a single direct export(raw, old_system, image, owner_workspace) would
need eight register words and does not fit the released contract. A bounded
outer design can instead have three independently bound HIA calls:

| Proposed phase, not implemented | Roots | Purpose |
| --- | --- | --- |
| Capture/prepare | raw160 mut, system 122880 mut, owner1336192 mut | Original frame/process admission; normalized request and explicit phase state |
| Enumerate | image read, owner1336192 mut, stage 4096 mut | Original directory owner and original four-provider coordinator graph; stage is system+66016 |
| Checked copy/publish | raw160 mut, system 122880 mut, owner1336192 mut | Original planner/checked terminal using system-local plan/owners/stage; publish raw result and committed cursor |

Each row consumes exactly six register words. The middle phase can use an
ordinary profile; the last phase can use the existing User-view profile and
exact native_disk_init_usercopy terminal. A new assembly callback would only
supply the real roots and enforce the explicitly returned phase statuses.
Each direct call, phase transition, root address, lifetime, and both final
loaded images would need independent binding. This is not equivalent to the
old single bridge call proof.

The existing owner currently commits its candidate cursor before returning
to its caller. A new outer transactional perimeter must keep that candidate
unpublished until the copy decision and must preserve the coordinator's
legitimate cursor progress on negative and zero results. A naive
enumerate -> copy -> return wrapper is therefore not yet a correct syscall
implementation. The following focused design task is to specify that
perimeter, including usercopy-prefix and fault behavior, before writing it.

## 6. Stack and reusable fixtures

The existing syscall stack is 262144 bytes. The actual checker
tools/check_disk_init_getcwd_owned_current_stack.py::prove binds both loaded
ELFs and every raw object, derives callback debt from real instructions, and
uses the unchanged condition:

    3 * maximum_reachable_stack_bytes + 4096 <= 262144

Its maximum includes capture/guard, callback prefix, observation, bridge,
terminal publication, callback dispatch, and same-stack fatal handling.
Every external return address is included. Unknown stack mutations,
unresolved indirect calls, recursive paths and unmodeled handoffs reject.
The boot 65536, fault 16384 and IRQ 262144 stacks have separate obligations.

The owner's object size is not a stack bound. A new phased callback needs
all three real call paths plus their original provider closures analyzed,
with no summation of sequential frames that have already returned and no
omission of genuinely nested calls. Both ELF text/relocations and final
input rereads remain necessary.

Useful existing qualification entry points are:

- tests/fixtures/disk_init_getcwd_owned_current_boot.S and .ld.in: actual
  capture, observation, process status, user entry and callback wiring.
- src/disk_init_getcwd_owned_frame.hepta::uc_frame_adapter and its
  read/write-word helpers: complete retained capture/result semantics.
- tests/test_guest_workspace_activation.py,
  arch/x86_64/workspace_activation_test.S and
  tests/default_task_workspace_activation_verify.py: separate real mapping
  terminal and guard/mode/refusal observations.
- tests/disk_init_getcwd_owned_frame_support.py and the current102 image,
  metadata and stack support: exact original graph and byte binding, which
  a new successor must preserve rather than relabel.

## 7. Remaining concrete default-route obligations

A first isolated CPL3 directory guest may inherit an explicitly opened root
directory FD and use fully admitted stable user pages. Such a guest can
establish real capture/copy/lifecycle execution, but does not establish
openat pathname integration or arbitrary faultable output semantics.

Default adoption additionally requires:

- A single authority for canonical FDs/OFDs, typed bindings and the exec pin.
  All allocator, final-close, dup/replace, close_range, fcntl duplication,
  cursor changes, and terminal process cleanup must participate.
- Typed treatment of read/write/truncate/stat/ioctl. Passing a directory to
  old carrier-inode regular-file code would expose the wrong object.
- Full pathname capture/resolution and immutable mounted-image identity;
  the internal open-by-ext2-inode entry is not a user openat implementation.
- A precise copyout transaction for complete/partial prefixes and failures,
  including negative/EOF cursor progress after tombstones. Requiring
  ret>0 to commit is wrong. Restoring every negative call's old cursor is
  also wrong.
- New physical qualification, actual guard access and mapped ownership,
  callback/native/metadata/relocation proof, and unchanged stack margins.
- Independent default-runtime successor/promotion evidence; the component's
  host model or standalone guest count cannot substitute for it.

The original canonical layout and original production sources were not
changed by this review.
