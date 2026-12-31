# Private fs-context umask owner

## Status

**SOURCE_ONLY_UNEXECUTED.** This component supplies a sequential value update
for a caller-owned, private fs-context record. Its caller must already hold
exclusive synchronization covering every access to that record. The component
does not obtain a task or fs context, create an owner, acquire a lock, execute
an atomic exchange, install syscall 95, or apply a mask to file creation.

The HIA source is `src/fs_umask_owner_v1.hepta`, blob
`72a0fd15cc5be4ab14171f6f58e8f049c00bd81a`:
11,849 bytes, SHA256
`83f8d07f01ca7375e8f4c59212ee5f25c011aba2630741c3fe8497c4e2356c0c`.
It has four functions, 23 blocks, 158 instructions, one public export,
and no imports. These are source inventories, not compiler or execution
results.

The matching ABI is
`compatibility/native-fs-umask-owner-v1-abi.json`, blob
`5d3d75e88a6380465d9a164f4a730fdfd370b07c`, 21,535 bytes, SHA256
`73eb0fcba626075b1f91eecbd2efe8443cb276d127d101f22a4fc2bb9ffd0aef`.

## Interface and caller authority

There is one public function and no init function:

~~~text
native_fs_umask_owner_exchange_v1(
    request: readbuf,
    owner: mutbuf,
    output: mutbuf
) -> u64
~~~

The effect bits are 14 (read, write, trap). Parameter codes `[6,7,7]`
expand to six physical words: request pointer/length, owner pointer/length,
then output pointer/length. The private status is the complete u64 result
in RAX. The three exact view sizes are 64, 64 and 16 bytes.

All three views must be stable resident allocations, pairwise disjoint
from each other and active native frames. This source does not perform
runtime pointer-overlap detection. It checks all three full unsigned
lengths before any payload access; an oversized or high-bit length is
refused. An accepted length does not make a NULL or inaccessible pointer
valid. Byte-based helpers impose no eight-byte address alignment on the
ordinary views.

A context ID identifies a shared fs context, not a PID. Multiple tasks
sharing one context must use the same coherent private owner and context
identity. Duplicating this record per PID would not preserve that shared
semantics. Context IDs, incarnations and revisions have full nonzero u64
domains; they are not narrowed to PID-sized values.

The caller supplies and authenticates the existing owner fields and the
association with the real fs context. No initialization is implemented.
In particular, the upstream default mask 0022 is not silently installed
into an arbitrary owner by this component.

Equality of supplied context/incarnation/revision fields is a stale-binding
check. It does not authenticate the record, obtain its lifetime, or provide
synchronization. The caller's exclusive protocol must cover every read,
write and observation of the private owner throughout the operation.

## Private record layouts

All described numeric words use little-endian u64 storage.

### Request: 64 bytes, read-only

| Offset | Field | Domain |
|---:|---|---|
| 0 | Version | 1 |
| 8 | Syscall number | Exact full-u64 95 |
| 16 | Expected context ID | Exact equality with owner |
| 24 | Expected incarnation | Exact equality with owner |
| 32 | Expected revision | Exact equality with owner |
| 40 | Raw mask | Any raw u64 |
| 48 | Flags | 0 |
| 56 | Reserved | 0 |

The complete request is preserved. Expected binding values are compared
at full width. Only the mask argument undergoes the C-int normalization
described below.

### Owner: 64 bytes, exclusive mutable view

| Offset | Field | Domain |
|---:|---|---|
| 0 | Magic | `HIAUMK01`, raw u64 3544415702255487304 |
| 8 | Version | 1 |
| 16 | Context ID | 1 through UINT64_MAX |
| 24 | Incarnation | 1 through UINT64_MAX |
| 32 | Private revision | 1 through UINT64_MAX |
| 40 | Canonical mask | 0 through 511 |
| 48 | Opaque word 0 | Any full u64 |
| 56 | Opaque word 1 | Any full u64 |

The two opaque words are neither read nor constrained. Their exact 16
bytes are preserved on every normal return, successful or refused.
They need not be zero and are not normalized.

This is a private serialization, not the layout of Linux
`struct fs_struct`. The real structure has fields such as users, seq,
root and pwd and carries `__randomize_layout`. A future caller must
not cast this private owner to that structure.

### Output: 16 bytes, exclusive mutable view

| Offset | Successful value |
|---:|---|
| 0 | Old canonical mask, full u64 value in 0..511 |
| 8 | Resulting private revision, full nonzero u64 |

This two-word output is a private protocol layout. Linux umask has no such
output buffer: its syscall returns the old mask directly. Private status
zero here tells the caller that these two output words are available; it
does not itself carry the old mask or prove that a real syscall was
performed.

Every normal refusal preserves all 16 output bytes. Success writes both
words, while any bytes outside the declared view remain outside this
component's write ranges.

## C-int normalization

The pinned Linux definition has the formal argument `int mask` and
masks it with `S_IRWXUGO`. The HIA performs two explicit wrap casts:

~~~text
raw_mask_u64 -> low32_u32 -> extended_u64
normalized_mask = extended_u64 & 511
~~~

On the selected x86_64 LP64 contract, this gives the same result as
interpreting the low 32 bits as C's signed int32 and applying 0777.
The high 32 bits of the raw mask cannot affect the result. Sign extension
of a negative int32 cannot affect the low nine retained bits either.

This normalization applies only to the incoming mask. It does not narrow
the syscall number, any identity, or a revision. The old owner mask must
already be canonical in 0..511; a larger or negative-carrier value in
that field is an owner-integrity refusal rather than a value to repair.

## Validation, revision and mutation

The source first checks shapes, request version/zero fields, and exact
syscall number. It then borrows the owner read-only, validates its
canonical fields, and reads the context, incarnation, revision and old
mask. That read loan ends before any subsequent write. Full binding
checks precede normalization of the new mask.

The private revision counts logical mask changes, not calls or actual
Linux atomic-exchange operations. It never wraps.

| Condition after successful validation/binding | Owner result | Output result | Private status |
|---|---|---|---|
| Normalized mask equals old mask, at any revision including UINT64_MAX | All 64 bytes unchanged | Old mask and current revision | 0 |
| Mask changes and revision is below UINT64_MAX | New mask at 40, then revision+1 at 32; all other bytes unchanged | Old mask and new revision | 0 |
| Mask changes and revision equals UINT64_MAX | All 64 bytes unchanged | All 16 bytes unchanged | Private EOVERFLOW |

An input with different high bits but the same normalized nine-bit mask
takes the unchanged branch. At revision UINT64_MAX it still succeeds:
only output is written, and all owner bytes remain unchanged.

On a changed success, owner bytes 0..31 and 48..63 are preserved. The
write order is mask, revision, output old mask, output revision. No
normal refusal remains after the first write.

This order is not an atomic publication mechanism. The unchanged branch
also must not be described as a hardware exchange: Linux may perform
an xchg even when the resulting value is identical, while this private
owner deliberately makes no owner stores on that branch.

## Private status and refusal scope

| Full u64 status | Private meaning |
|---|---|
| 0 | Success; use output old-mask/revision fields |
| 18446744073709551594 | EINVAL: wrong shape or request version/flags/reserved |
| 18446744073709551578 | ENOSYS: request number is not exact full-u64 95 |
| 18446744073709551611 | EIO: noncanonical owner |
| 18446744073709551605 | EAGAIN: stale context/incarnation/revision binding |
| 18446744073709551541 | EOVERFLOW: changed mask at terminal private revision |

These are private protocol statuses. EOVERFLOW is not asserted to be a
failure mode or return value of Linux umask. A future syscall adapter
must keep private errors separate from the original old-mask return
semantics.

All normal refusal returns occur before any owner or output write and
preserve both writable views completely. This preservation statement
assumes the declared resident, stable, disjoint and exclusive roots.
It does not cover hardware faults, invalid mappings, asynchronous
writers, unstable values, out-of-domain aliases, or observation between
byte stores. No multiword atomicity, fault rollback or concurrent
linearizability is qualified.

## Real Linux synchronization remains separate

The source basis is immutable
[`gregkh/linux` commit 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d](https://github.com/gregkh/linux/tree/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d).

The [umask definition in kernel/sys.c, lines 1963–1967](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/sys.c#L1963-L1967)
uses `xchg(&current->fs->umask, mask & S_IRWXUGO)`. It does not take
`fs->seq` around that operation. The
[`current_umask` accessor](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/fs_struct.h)
performs an ordinary read, and
[`copy_fs_struct`](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/fs_struct.c#L112-L130)
copies the umask field.

Consequently, holding Linux `fs->seq` alone is not asserted to coordinate
this private protocol with all original mask reads and exchanges.
A real integration needs a separately established synchronization
relationship covering the actual participants. The present source only
assumes exclusive access to its own private owner.

The caller must also resolve the relevant actual `current->fs`,
including temporary overrides and its distinction from `real_fs`.
Shared lifetime, reference counts, context copying/unsharing and task
association remain unimplemented. No file creation mode, ACL, default
permission application or filesystem operation is performed.

## Fixed provenance and helper reuse

| Whole upstream file | Bytes | Git blob |
|---|---:|---|
| `kernel/sys.c` | 74,599 | `755bfa5ccd92c632298a84954e79e662cef0e442` |
| `include/linux/fs_struct.h` | 2,063 | `97eef8d3863dd3227c11d624768cd06229eaa269` |
| `include/linux/stat.h` | 1,971 | `9c570913286224dcc5f9424b989f347671567889` |
| `include/uapi/linux/stat.h` | 7,879 | `1686861aae20a6e4f3aec35a301016deaecae870` |
| `arch/x86/entry/syscalls/syscall_64.tbl` | 15,906 | `d5b6045b0090cce8f4fe91d113b53d6b814fde45` |
| `fs/fs_struct.c` | 6,208 | `34699f3b6f8819e5a11d1efbbb0a85e38101fc43` |

Complete original bytes and seven precise regions are retained in
source-basis blob `6bef0d55abfda3fa092aa5ea1ee5f5d4145e8872`,
125,506 serialized bytes, SHA256
`507f9186e60c7a2b8b09857ec73da0b96e94e8b2e9be7b2539ba002c3d8267df`.
The six originals total 108,626 bytes. This passive source basis is
not a C preprocessing or compilation closure.

The existing provider `src/disk_init_brk_plan.hepta`,
blob `8e21f07008993d3a0522e86b69d9a23bc49e0f21`, supplies the
complete `brk_read_word` and `brk_write_word` bodies. Only their
function names become `fs_umask_read_u64` and
`fs_umask_write_u64`. The original planner source and ABI,
`98488b3cd8f1dc1740e8c037fdeac8f939b8187e`, remain unchanged.
Neither original public planner function is called.

## Readonly author and remaining gates

The source author is `tools/author_fs_umask_owner_v1.py`. Its prepared
command, which has not been run, is:

~~~sh
/usr/bin/python3.12 -I -S -B tools/author_fs_umask_owner_v1.py --check
~~~

Both its default invocation and `--check` are readonly source checks.
The selected source cohort consists of the original provider and ABI,
the new HIA and ABI, this document, and the author itself. The author
uses standard-library file/identity checks, exact source reconstruction
from the new text and the two renamed complete helpers, and before/after
source identities. It does not compile, execute HIA, import a model,
acquire a context, or perform an umask operation.

Future validation must independently bind all actual tools and inputs,
check the six-word ABI, decode the complete real object and every
export under the unchanged 65,536-byte primitive stack policy, and
observe actual owners, guards and full-width results. The source has
one planned object/export and no cross-object source call sites; those
facts do not supply a measured machine-call count or compiled stack
result.

Focused future cases should cover all exact shapes and refusal
precedence; raw mask low32/sign/high32 behavior; all noncanonical owner
fields; full-width binding mismatches; unrelated opaque bytes; changed
and unchanged masks at revision 1, MAX-1 and MAX; complete preservation
on every normal refusal; and separately carried actual state for tasks
sharing one context. Such cases are a plan, not observed results.
Physical aliasing, permissions, read/write order, target acceptance and
concurrency cannot be inferred from source text or ordinary value
examples.

No existing route, core source, compiler, host job, native test, CI
workflow, guest image, or Git ref is changed by this source preparation.
