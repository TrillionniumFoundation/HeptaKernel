# Statx frame-routing source candidate

`src/x86_vfs_frame_bridge_statx.hepta.in` is a separate source candidate derived from the complete fixed bridge and resident statx module. The production `x86_vfs_frame_bridge.hepta`, owner path, build commands, workflow triggers, object pins, and default selection are unchanged. This candidate has not been compiled or called.

The candidate keeps the original **hepta.hia.program.disjoint.v1** header, both exports, and all four imports. The standalone statx module originally has **hepta.hia.program.link-views.v1**; only its complete 26 function bodies are appended, without its header or export list. Source embedding does not establish compiler-profile compatibility, an ELF ABI, ordinary graph admission, or runtime acceptance.

## Exact routing change

The outer frame still validates its 160-byte raw root, 4096-byte user root, and 13712-byte context; checks the original process state; and captures the original raw frame into the 128-byte saved snapshot. Identity, exit, fstat, and unrelated dispatch paths retain their complete prior bodies.

The existing metadata predicate for syscall numbers 4, 6, and 262 additionally admits **low32 number 332**. The existing packet path copies all 128 saved-register bytes and 96 namespace bytes. In `frame_path_metadata_select`, 262 still selects the existing newfstatat function. A new comparison sends 332 to `native_vfs_statx`; the old path-stat fallback remains unchanged. Both selection levels mask the syscall number to its low 32 bits.

Saved R8 is at byte **48**. The raw-frame adapter copies raw R8 at byte 56 to that saved offset, and the packet constructor preserves it. The statx unit consequently reads its fifth syscall argument from packet offset 48, with RDX flags at 40 and R10 requested mask at 64.

Exactly two original functions change, through three declared text edits. All 70 other original functions are byte-identical. Appending the complete statx bodies produces 98 functions. The independent review reconstructed the entire candidate forward and the original bridge backward, checked all 361 call-name references, and compared every existing borrow and loan-end line.

## Views and loan order

| Region in context | Half-open byte interval | Purpose on the statx path |
| --- | --- | --- |
| Namespace | [0, 96) | Read-only packet source |
| Packet | [96, 320) | First constructed, then passed as a 224-byte read view |
| Stage arena | [320, 4512) | Unchanged on this path |
| Canonical state and pin | [4512, 13536) | 9024-byte read view |
| Saved snapshot | [13536, 13664) | 128-byte raw-frame capture |
| Adapter request | [13664, 13680) | Operation and full-width result staging |
| Process record | [13680, 13712) | Existing active-state validation, otherwise unchanged |

All three packet-construction loans end before the metadata read loans are created. The private statx call receives `(packet:readbuf, user:mutbuf, state:readbuf)` with lengths 224, 4096, and 9024. Both metadata loans end before the result is staged. These source relationships preserve the existing loan sequence; physical accessibility, nonaliasing, ownership, and stability remain caller preconditions.

The raw, user, and context roots must be mutually physically disjoint and stable for the full synchronous call. The packet provider must satisfy its existing exact-copy contract. No real mapping, privilege, page-table, interrupt, faultable usercopy, or SMP property follows merely from these numeric spans.

## Errno transport and writes on failure

The statx result stays a full u64 through the private selector and outer frame. The result path writes adapter operation 1 at context offset 13664 and the complete result at 13672. The original adapter publishes that result into raw RAX bytes [112, 120).

The frame function's u32 return is an **adapter/transport status**. It may be zero while raw RAX contains a negative statx errno. A nonzero packet-provider result retains the existing EIO mapping. A final adapter error remains its original status; it is not silently converted into a statx result.

A statx rejection preserves the unit's packet, user, and canonical-state arguments under the unit contract. It does **not** imply that the whole frame context was unchanged. The frame may already have initialized its adapter request, captured saved registers, and constructed the packet. It then stages and publishes the errno. Early shape or inactive-process refusals retain their earlier behavior. This candidate neither removes those writes nor claims transactional rollback.

The successful statx output remains the bounded 256-byte representation specified by the separate resident ABI. Its 0x71f mask does not claim clocks, mounts, DIO, atomic-write, permission-enforcement, or general-filesystem support.

## Evidence and remaining qualification

The fixed parent is 708348358e4854bbc9d9db8bd04e4dc107337e72; the fixed appended unit is 6c5c3ca053e695c52c5da336b233e41d9d5bf547. The candidate is 80e1187db6afdc4791ce86330f2b0774a64847c9, 207199 bytes. The author derivation is 839c7c0f94f224ddd941e8fde78a14e99431006b; the independent source review is recorded separately under `independent-review/`.

No compiler, HIA evaluator, frame owner, target, guest, or old project method was called for this contract. Compilation, whole-object evidence, typed graph admission, independent runtime checks, and any production/default integration remain pending. No system gate is closed by this source-only candidate.
