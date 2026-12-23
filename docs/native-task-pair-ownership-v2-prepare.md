# Task-pair ownership version 2 candidate preparation

`native_task_pair_ownership_v2_prepare` constructs a complete **CANDIDATE** with
two independently checked PMM records. It calls the original pair initializer
and validator, retaining the original pair, discovery and pages native objects.
It issues no physical grant and makes no privileged mapping change.

## Ordinary six-word interface

| Root | Access | Exact bytes | Contents |
| --- | --- | ---: | --- |
| `boot` | Read | 16,384 | Existing admitted boot record format |
| `work` | Mutable | 102,912 | Original scratch 53,504; private pair 49,408 |
| `owner` | Mutable | 49,664 | Version 2 header 256; complete pair 49,408 |

All roots must already be mapped, live and pairwise disjoint. Mutable access
must remain exclusive for the entire call. No concurrent reentry, mutation or
remapping is permitted. Recorded PFNs are never dereferenced by this component.

The entry checks exact full-width lengths, then scans the entire owner for zero.
Shape mismatch returns `-22`; any nonzero owner byte returns `-16`. These early
refusals preserve every root and precede the boot-format check. Later work may
contain diagnostic state, while every refusal still preserves the complete boot
and owner.

The private pair is cleared, original init is called, and original validation
recomputes the complete pair in scratch. Both results must succeed before any
owner write. Publication copies all pair bytes, writes non-magic header words,
then writes the magic last. Provider errors retain their original `u64` result.
The ordinary exclusive-buffer contract does not establish concurrent or
crash-atomic publication.

## Header and independent model

The ABI JSON fixes 32 little-endian header words: `HKOWN002`, version 2,
extent 49,664, state 1 (`CANDIDATE`), generation 1, two domains, pair offset 256,
pair bytes 49,408, boundaries `0xc01000 / 0x2000000 / 0x4000000`, page bytes
4,096, six roles and twelve metadata allocations. Active borrows, enabled
issuers, actual boot authority binding, freeze epoch, operation sequence, last
result and reserved words are zero.

The model uses the existing independent set-based PMM oracle. It separately
decodes both final allocator bitmaps: occupied sets must equal the six recorded
PFNs per domain, all twelve PFNs must be distinct, and map eligibility after
reservation exclusion must contain every recorded claim. These are candidate
metadata checks, not firmware authentication or live issuer authority.

The directed model has 502 cases and 65 successes. It covers capacities 0–7,
32/33 arenas, full-width attributes, overlap exclusion, reservation rounding,
high-address and overflow records, boot format and duplicated fields, complete
owner freshness, full-width declared lengths, opaque boot data and arbitrary
scratch bytes. Successful owner reuse must refuse without writes.

## Native graph and evidence policy

The new caller uses the already released Compact compiler with the same ordinary
six-word ABI. The Disjoint draft was rejected before any subject execution:
the complete four-object graph required 68,224 bytes under the unchanged
`3 * (bound + 8) + 4096` rule, beyond the 65,536-byte budget. The failed source,
objects and reports remain separate evidence. The Compact choice changes caller
frame layout; the three original provider objects and stack rule remain intact.

The native harness verifies every complete object text, each allowed `rel32`
change, ABI bytes in actual linked order, loaded text, and the complete call-graph
stack bound. It retains full before/after roots, 64-byte guards, actual pointers
and fsynced ENTER/RETURN records. Two extra production calls reuse the actual
owner and scratch allocations. Two compiled controls publish too early on a
late initializer refusal or omit an opaque boot byte; complete expected bytes
must detect both. Saved readback runs no new subject or compiler.

The completed campaign passed 504 production calls (66 successes and 438
refusals) and both compiled controls. The complete 73-function graph has a
20,328-byte bound and requires 65,104 of 65,536 bytes under the unchanged rule.
Independent saved readback checked 36 source inputs and 673 artifacts and
introduced zero new subject, compiler or admission calls. The qualified caller
object is 11,728 bytes with SHA-256
`915c268bb786fa933c213f52247c6a82166ff36d68b429fc01ba836c67269261`.
This standalone graph qualification does not include an additional boot adapter
or establish a complete boot stack proof.

## Privileged obligations

A separate boot adapter must prove real boot-map provenance, exclusion of all
resident/reserved ranges, absence and unreachability of the old global issuer,
and physical binding of the private PMM states before promoting to `BOOT_OWNED`.
Freeze/transfer additionally require stopped issuance, no live borrows and
stable CR3, interrupt and mapping state. Clearing legacy magic does not revoke a
live grant. This candidate component does not connect the default runtime or
close the directory workspace lease integration blocker. Full Linux acceptance
remains HOLD.
