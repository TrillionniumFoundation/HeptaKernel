# Captured-frame getrusage through the owned-page transport

`native_task_getrusage_owned_frame` joins the retained disk syscall-frame adapter
to the retained owned-page getrusage transport. It accepts supplied coherent
accounting records, derives both syscall arguments from the captured frame and
publishes a handled result through the original adapter. It does not activate
the default runtime or acquire live accounting.

## Interface and provenance

The User-view contract4 export has six machine argument words:

```text
(mutbuf160 raw, readbuf65600 owners, mutbuf5344 context) -> u64
```

The complete function section from `task_getrusage_owned_copyout.hepta` is
included byte for byte in the same module. Its previous public function becomes
a private function by appearing outside this module's export list; its body and
helpers are unchanged. The module retains the exact three original imports:
ordinary values-step, ordinary owner planner and the existing privileged
`native_disk_init_usercopy` terminal. It adds no privileged external name and
does not change the compiler allowlist, ordinary gates or effect metadata.

The original `x86_vfs_syscall_frame.hepta` body is retained with four deterministic
private function renames. This preserves its size, operation, selector, RIP/RSP,
flags and RCX/R11 binding checks. Both retained source identities and exact body
identities are part of the new ABI.

| Context offset | Bytes | Purpose |
|---:|---:|---|
| 0 | 272 | Immutable version1 plus three supplied raw88 records |
| 272 | 288 | Constructed owned-copyout request |
| 560 | 4640 | Original owned-copyout workspace |
| 5200 | 16 | Original adapter request |
| 5216 | 128 | Original captured register snapshot |

The records begin at8/96/184 in SELF/CHILDREN/THREAD order. The original selector
decides which record is validated. Owners must be aligned4096 and context must
be aligned8. The nested stage starts at848 and plan at5008, preserving their
original alignment requirements.

## Capture, ordering and status

| Value | Raw offset | Saved offset | Interpretation |
|---|---:|---:|---|
| Syscall number / RAX | 112 | 0 | Low32 must equal98 |
| `who` / RDI | 72 | 24 | Original provider's int low32 rule |
| Destination / RSI | 80 | 32 | Original full64 value |
| Published result | 112 | — | Full64 RAX only |

Full-width root extents and context version precede all adapter or provider
access. The original adapter first admits and captures the raw frame. A
supported syscall causes the request to be constructed from the actual saved
arguments and immutable accounting prefix. The private original owned function
then performs its unchanged values, staging, ownership planning and transfer
sequence. Public result publication happens only after full64 classification.

| Disposition | Handler return | Raw frame |
|---|---:|---|
| Invalid root extent or context version | -22 | Preserved |
| Adapter refusal | -5 | Preserved |
| Unsupported low32 syscall number | -38 | Preserved; owned transport is not called |
| Owned result0 or-14 | 0 | Only RAX receives that full64 result |
| Owned result-22 with unsupported low32 `who` | 0 | Only RAX receives-22 |
| Owned result-22 with valid `who` | -5 | Preserved |
| Any other owned result | -5 | Preserved |

The handler return is distinct from the Linux result placed in RAX. Valid
selectors are0,1 and0xffffffff. Kernel-owned accounting or ownership failures
are not published as a Linux selector error. Unsupported selector refusal
continues to precede user-destination planning inside the retained transport.

## Memory and partial-transfer contract

All three roots must be live, stable, fully allocated, ordinarily disjoint and
exclusively owned throughout the call. Raw-frame and complete context backing
must also be physically disjoint from every destination page. Those portions
are not all passed to the terminal, so ordinary pointer-range separation does
not prove their physical nonaliasing. The existing ownership, CR3, identity
mapping, IF/DF and serialized-publication preconditions continue to apply.

Owners and the272-byte prefix are preserved. Only raw RAX changes on a handled
return; the entire raw frame is preserved on an unhandled return. Private
context scratch may change on normal errors. The original partial-prefix
policy remains: a complete144-byte result is success, a shorter accepted prefix
produces EFAULT, and inconsistent transfer statuses are internal failures.
Destination writes that already occurred are retained. There is no rollback,
atomic publication or general fault-recovery claim.

## Compilation and host evidence scope

The production graph has six objects: the new combined User-view caller, four
unchanged ordinary providers and the raw privileged terminal. The original
gate24 admits only the four ordinary objects. Strict caller metadata, complete
linked text and original relocation binding are separate obligations. The real
privileged library is compiled and statically inspected only.

Stack checks use the explicit
`heptakernel.owned-syscall-transport-component-stack.v1` profile, retaining the
source-bound262144 syscall reservation and the original
`3 * (reachable stack bytes + 8) + 4096` rule. Every new graph must be measured;
the older owned component's72,880-byte result does not qualify this frontend.
Standalone65536 remains **HOLD**. The actual runtime image, complete syscall
caller, nesting and integrated stack ownership remain unqualified.

Ordinary host graphs retain the exact compiled caller while substituting an
explicit ordinary terminal double. Separate controlled ordinary planner and
values providers exercise full64 status classification. Guard bytes and whole
roots are compared; the immutable prefix, non-RAX frame bytes and admitted
ordinary root separation are checked. Invalid-alias controls must be rejected
by the host admission observer before any native entry. They do not establish
physical nonaliasing. Numeric user addresses remain model data and are never
dereferenced by the host harness. Partial-transfer host evidence covers status
and retained scratch/diagnostic state, with zero real production-copy credit.

The default callback still accepts `(mutbuf160,mutbuf4096,mutbuf122880)->u32`.
This additive export is not a replacement for that ABI. Default integration
requires a versioned router/context layout, an authenticated accounting source,
whole-image ownership/stack checks and guest evidence. Full Linux acceptance
remains **HOLD**.
