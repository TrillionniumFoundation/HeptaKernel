# Inactive initial-task context owner

This component adds a concrete source-level producer sequence for the one fixed
boot task. It does not change the runtime call graph. It does not establish
kernel authority merely because an input buffer contains a pointer, an integer
identity, or a valid record.

The two new HIA sources have separate roles:

* `src/disk_init_task_owner.hepta` contains a readonly preflight, a conditional
  publisher, and a checked metadata retirement operation.
* `src/disk_init_task_owner_start.hepta` calls that preflight, then the unchanged
  `native_disk_init_context_start`, and publishes the owner only after the
  provider returns a full 64-bit zero.

All new source operations are ordinary bounded data operations. The author
checks source identities, types, call edges and publication boundaries. No
compiler, native subject, prelink entry, library or guest is invoked by the
author. No callback return, privileged transition or VM transaction is added.

## Why a separate initial-task contract is necessary

The frozen terminal/wait ledger is a live-child relationship: it requires a
positive parent PID and a distinct positive child PID. The default frame bridge
instead returns PID/TGID 1 and PPID 0. Its existing 32-byte process record has
four words for terminal state, exit status, syscall number and cleanup result;
it contains neither a task incarnation nor an MM identity. The existing
live-child ledger and `task_mm_policy_lifetime` source remain unchanged.

This producer has no caller-supplied PID, parent PID, incarnation, capability,
ready flag or selected-task scalar. It produces TID/TGID 1, PPID and parent
incarnation 0, and the descriptive incarnation 1 for one unreused boot
allocation. The incarnation value alone has no authority. The allocation must
be bound by the actual trusted boot caller and remain resident and unreused.

Other task-view, task-lifecycle and active-task publications exist in the
repository. They have their own bounded fixture and caller-provenance
contracts. They are not automatically the owner of the default disk-init task.

## Exact public interfaces

| Export | Root shapes | Return | Purpose |
|---|---|---|---|
| `native_disk_init_task_owner_preflight` | readonly request 80, readonly late 1280, readonly owner 128 | u32 | Check all refusible metadata before the original provider |
| `native_disk_init_task_owner_publish` | readonly request 80, readonly late 1280, mutable owner 128 | u32 | Conditional, non-refusing publication after the proved source sequence |
| `native_disk_init_task_owner_retire` | readonly expected owner 128, readonly process terminal 32, mutable current owner 128 | u32 | Full-byte stale check and one-way terminal metadata |
| `native_disk_init_task_owner_start` | readonly request 80, mutable late 1280, mutable owner 128 | u64 | Preflight, actual original provider call, then conditional publication |

Every public entry uses six machine argument words. The metadata source uses
the released link-views profile; the coordinator uses the released disjoint
profile. These are source ABI declarations, not observed native metadata or
compiler qualification. The three metadata exports have effects masks 10, 14,
14 respectively; the coordinator and original context provider have mask 14.

The publisher is deliberately conditional. It is not an alternative admission
API: a caller must prove successful preflight, the same stable readonly request
and startup, the unchanged zero owner, and an actual zero result from the
original context provider. Its body has no ordinary refusal branch. Under
those preconditions it reads all six dynamic input words before its first
store, writes all 128 output bytes exactly once, and returns zero. Bounds traps
remain part of the HIA semantics; this conditional source derivation is not a
proof for arbitrary malformed direct publisher calls.

## Owner128 fields

The record is 16 little-endian u64 words. Its magic is `HIATOW01`, version 1.

| Offset | Field | Producer |
|---:|---|---|
| 0 | magic | Written last |
| 8 | version | 1 |
| 16 | state | 1 = constructed context binding; 2 = terminal metadata |
| 24 | task incarnation | 1, for this single unreused boot allocation |
| 32 | TID | 1 |
| 40 | TGID | 1 |
| 48 | PPID | 0 |
| 56 | parent incarnation | 0; no represented user-task parent |
| 64 | context base | request + 48 |
| 72 | syscall stack base | request + 32 |
| 80 | syscall stack top | request + 40 |
| 88 | captured-frame slot | context base + 192 |
| 96 | callback entry | request + 24 |
| 104 | initial frame | context base + 32 |
| 112 | initial user RIP | late + 464, the original startup entry |
| 120 | initial user RSP | late + 536, the original stack receipt |

State 1 describes a successfully constructed context binding. It does not
assert that a CPU has entered the task, that the task is currently running, or
that an MM, credential or resource-limit owner has been established.

The record contains no MM identity, DATA/MEMLOCK limits, locked-page count,
default-lock flag or capability state. Those must come from the separate
actual producer and ownership work. A future MM association must bind this
real allocation and an independently owned MM generation; the record must not
be relabelled as the old live-child ledger.

There is no replacement, task-switch, reset or rebind export. The constructor
requires an all-zero target. External clearing and reuse of the target are
forbidden caller actions; a zero test cannot detect an external erase or
authenticate a new lifetime. The task incarnation never wraps or advances in
this bounded profile. Normal retirement changes only the state word, and a
second retirement using a retired expected record is refused.

## Original provider preserved and checks before its writes

The original source is
`src/disk_init_context_start.hepta`, whose two roots are request80 and
late1280. It increments the call counter at late+1264 before calling
`native_disk_init_user_context` with request80, startup88 at late+464, and
context192 at late+0. It then saves the provider status at late+1272 and returns
the u32 status zero-extended to u64. The request and startup remain readonly.

The new preflight checks, in order:

1. Exact root lengths 80, 1280 and 128.
2. The original `context_request_valid` body, copied byte-for-byte.
3. The whole 1280-byte late numeric extent, disjoint from the declared syscall
   stack, callback addresses and IRQ-state extent.
4. The original startup predicates, with only the reader changed to add the
   fixed 464-byte base. Reversing that adaptation recovers the exact original
   `context_startup_valid` function.
5. All bytes in late[0,200) are zero, covering the original 192-byte output
   context and the existing adjacent captured-frame slot.
6. All 128 owner bytes are zero.
7. The original context-start call/status observation words at late[1264,1280)
   are zero, making this a one-attempt initial-boot producer.

The original readonly word reader and request validator are copied exactly.
The original context-zero requirement is retained by the stronger 200-byte
check. The additional whole-late check uses the already validated kernel-end,
stack and IRQ bounds; subtraction and pointer-offset addition have explicit
non-wrapping preconditions. These remain numeric consistency checks, not
actual pointer authentication.

A preflight failure preserves all roots and prevents the imported provider
call. Its private component statuses 1..7 become 65536+status in the
coordinator. The original provider's full u64 nonzero result is returned
unchanged. On provider failure, owner128 is unchanged, but late may already
contain the original updated counter and status. No outer zeroing or rollback
is performed. It would be incorrect to claim that every provider failure
preserves the full late root.

After actual provider success there is no additional ordinary metadata
validator that can refuse. The coordinator borrows the same late root
readonly and invokes the conditional publisher. The provider leaves startup88
unchanged, so the initial RIP/RSP publication uses the same admitted startup
words.

## Retirement and exact exit hook

The retirement operation first checks root shapes, then the expected
constructed-owner format, the complete 128-byte expected/current equality,
and the existing process32 terminal relation. It accepts only:

* syscall number 60 or 231;
* exit status in 0..255;
* state 1 together with cleanup result zero, or state 2 together with cleanup
  result nonzero.

Those predicates match the existing frame bridge's `exit_cleanup` publication.
All checks precede the only store operation. Success writes state 2 at
owner[16,24) and leaves the remaining 120 bytes unchanged. All ordinary
refusals preserve the whole current owner; readonly roots remain unchanged.

This is metadata retirement. It does not close descriptors, free an MM,
reclaim physical pages, publish a wait event, or prove the authenticity of a
supplied process record. The future caller must bind process32 to the actual
`system_context+79280` allocation and the owner to its unique kernel root.

The actual hook must cover both frame-bridge results: 16 for successful
descriptor cleanup and 18 for failed cleanup. Adding a hook only in assembly
`process_exit` would miss the latter, because the current callback sends 18
to the fatal path. The existing `native_disk_init_exit_publish` is an observer
that copies selected process fields; it neither revalidates the record nor
performs task/MM revocation.

A future dispatcher must validate current-owner selection before descriptor
cleanup and keep exclusive ownership through the terminal result and metadata
retirement. No concurrent publication or atomic transaction is supplied here.
Fatal exceptions before this ordinary terminal path still need a separate
safe owner/lifetime policy; the current machine-wide fail-stop is not general
Linux teardown.

## Actual allocation and entry binding still required

The current source component has no instruction that can discover the address
of a borrowed buffer. The caller's request contains numeric addresses, but
supplying those numbers with a buffer does not prove they refer to it.

A runtime integration therefore still has to establish all of the following
from the exact linked image and actual call sequence:

1. Allocate one new supervisor-writable, nonexecutable owner128 root with a
   fixed linker symbol; account for it in the runtime root inventory,
   reservation geometry, disjointness and stack proofs.
2. Bind request80 to the actual `user_context_request` and late1280 to the
   actual `user_context` late aggregate. Preserve the actual adjacent
   `captured_frame = user_context+192` and `initial_frame = user_context+32`
   relations. The existing reserved request word at +56 stays zero.
3. Preserve the complete accepted ELF/startup/physical-page/stack preparation
   route before the original context constructor. The complete image is the
   actual-size prefix at `startup+1256`, with size in runtime+160. A numeric
   entry or an ELF accounting record cannot substitute for that producer.
4. Bind the new owner-start call to the one initial-boot context call before
   GS, SYSCALL setup, timer activation and first user entry. Preserve the
   original provider and full-width status guard.
5. Resolve current task from the fixed kernel owner root and actual admitted
   entry frame before every owned usercopy and legacy fallback path. In the
   present first-entry callback prefix, captured frame and callback RSP are
   derived from syscall_top-160 and syscall_top-224. The existing observer
   records scalars without revalidation; its wrapping counter is not a task
   incarnation or MM generation.
6. Keep the one-BSP, non-nested, no-other-owner-writer assumptions explicit.
   This source provides neither synchronization nor a general scheduler.

The existing outer usercopy route already consumes three views. Adding a
fourth owner view would exceed the released six-word public transport. A
future outer owner-aware aggregate or separately bound guard call is needed;
the existing 122880-byte system root must not be silently reinterpreted or
extended into unproved padding. No such route or assembly change is included.

## Exec, reuse and policy boundaries

The current default dispatcher has no syscall59 image-replacement route.
`native_disk_init_exec_start` is the initial boot fetch/prepare sequence,
and the separate exec-image plan is still private preparation. A future
successful exec must keep task identity, establish a new real MM/image
allocation and generation, stage coherent policy/FD/frame state, then switch
the selected association in the actual commit path. This fixed initial-image
record cannot be edited to simulate that operation.

PID reuse, task-slot reuse and external clearing are outside this protocol.
They require a real allocator/lifetime producer and a new non-wrapping
incarnation, with old references retired before reuse. Comparing a pointer or
a constant tag is not an ABA or lifetime proof.

The default VM producer remains v1 until the separate migration is
integrated. Its publication words at 360/368/376 are reserved zero, so they
cannot be read or overwritten as if v2 global-epoch/heap fields were already
live. This owner source neither initializes that state nor activates syscall12.

No capability is inferred from PID1, numeric UID0 returns, or the Linux
resource-limit defaults. No DATA/MEMLOCK or locked_vm ownership is added.

## Evidence and claim boundary

The ABI and conditional proof record all frozen source dependencies, exact
helper derivation, typed source graph and write boundaries. Running the author
only reproduces text/JSON and performs static checks.

A source model may interpret the closed metadata entries with fully allocated
ordinary buffers. Calls to the conditional publisher model only its data
postcondition under stated assumptions. Substituting a provider double must
not be counted as execution of the original context provider or as runtime
qualification. The coordinator itself remains a source-level composition
until separately compiled, statically linked/bound and admitted through the
actual caller.

All source-only, model-only, compile-only and runtime claims must remain
separate. Full Linux acceptance remains HOLD.

## Pinned producer references

The investigation uses commit
[a5565fa78522b6c6a9664196ef91a9d376ded00f](https://github.com/TrillionniumFoundation/HeptaKernel/tree/a5565fa78522b6c6a9664196ef91a9d376ded00f).
The exact input bytes and Git blobs are recorded in the generated ABI/proof.

* [Initial boot call order and physical roots](https://github.com/TrillionniumFoundation/HeptaKernel/blob/a5565fa78522b6c6a9664196ef91a9d376ded00f/arch/x86_64/disk_init_boot.S).
* [Original context coordinator](https://github.com/TrillionniumFoundation/HeptaKernel/blob/a5565fa78522b6c6a9664196ef91a9d376ded00f/src/disk_init_context_start.hepta) and [context admission](https://github.com/TrillionniumFoundation/HeptaKernel/blob/a5565fa78522b6c6a9664196ef91a9d376ded00f/src/disk_init_user_context.hepta).
* [Default PID constants, process record and exit cleanup](https://github.com/TrillionniumFoundation/HeptaKernel/blob/a5565fa78522b6c6a9664196ef91a9d376ded00f/src/x86_vfs_frame_bridge.hepta).
* [Exact runtime image/root binding](https://github.com/TrillionniumFoundation/HeptaKernel/blob/a5565fa78522b6c6a9664196ef91a9d376ded00f/tools/build_disk_init_runtime.py).
