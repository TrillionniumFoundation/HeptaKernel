# Versioned current-MM usercopy transfer candidate

The versioned transfer consumes the committed eight-frame current-MM contract.
It retains the complete original 38,195-byte transfer through a checked inverse
and leaves the original source, default runtime, build pins and privileged
allowlist unchanged.

This is a source/compile/static-link and owned-byte metadata result. Its exported
privileged entry, generated object, CR3/mode observers, byte copier and physical
memory have not been executed. Runtime and full-kernel qualification remain HOLD.

## Entry and caller contract

The source uses the existing kernel-tlb profile. Raw export `f0`
has the same six scalar arguments: plan pointer/192 bytes, owners pointer/65,600
bytes, and stage pointer/4,096 bytes. The candidate linked symbol is
`native_disk_init_current_mm_usercopy_transfer_v1`.

The original flags, CPU mode, numeric-root and disjointness checks precede
schema dispatch. Only HKUCP002 selects the current branch; the complete original
entry is retained privately as `mt_legacy_transfer`. The legacy branch
repeats the original read-only preflight before running its unchanged body.

As in the original transfer, the caller must first obtain complete planner
admission of the same immutable owner snapshot and full plan. Current plans
require the versioned ordinary planner and its real current ownership provider.
The transfer does not independently rerun the entire PMM graph. Exclusive
single-BSP execution, no nested/NMI/preempting owner mutation, resident roots,
a stable admitted mapping, clear IF/DF, and no kernel red zone remain mandatory.

## Current branch

The accepted combination is HKUCP002/version 2, HKXMC001/version 1,
HKXMR001/version 1, and HKXMM001/version 1 in committed phase 2. Pending phase 1
cannot reach transport. The 512-byte record must declare 8 frames, 6 user frames,
2 table frames and purpose 4. All eight physical addresses are aligned, distinct
and in the admitted pool. Arena indices are bounded by the pool's arena count.

Generation is bound across plan, publication and anonymous book; execution
generation is at least 2, below the sentinel, and no newer than publication.
The PML4, PDPT and kernel PD match both the configuration and record. Configured
user PD and recorded user PD/PT match frames 6 and 7. Reserved record words
must be zero. Current metadata is checked again before the unchanged copier.

The complete 192-byte plan is checked, including every used segment field,
continuity, bounds and unused words. Initial user segments use kind 2 and only
indices 0 through 5. Both table addresses are rejected as any initial or
anonymous data candidate. Anonymous segments retain kind 1 and the original
book and selected-table rules. Code remains read-only; data/anonymous NX and
direction-specific writable permissions remain exact.

New PD/PT identity leaves are checked before either pool-backed table is
dereferenced. Actual CR3 and the original shared low/high parent relationships
remain part of the privileged entry. Selected PTEs bind the expected frame and
permissions; only the original permitted accessed/dirty bits are ignored.

### Producer requirement still open

The current PD must contain PD[0] = current PT | 7 and
PD[1] = selected anonymous table | 7, including an empty anonymous book.

The existing joint shadow producer initializes PD[1] to zero. Its unmodified
table therefore remains refused by this candidate. A future terminal must
establish the selected anonymous-parent relation before claiming compatibility.
The owned-byte tests expressly include the zero-parent refusal. Their accepted
table arrays are derived synthetic data, not evidence that the existing shadow
producer, hardware installation or translation retirement has passed.

## Exact legacy preservation

All 15 original non-entry functions are retained byte-for-byte, including the
sole `x86.mmio.write32` site and complete masked byte copier. Restoring only
the private original entry name and discarding additions reproduces all 38,195
original bytes and SHA-256
`b7a6ca842e04585c817825f9974f907b97d2a6f3313b8f727056303adb16f1ff`.

No new intrinsic, external import, page-table store, CR3 write or fault recovery
is introduced. This is a candidate consumer, not a terminal that commits an
address space or releases old frames.

## Reproducible checks

```sh
python3 tools/author_disk_init_current_mm_usercopy_transfer_v1.py --check
python3 tests/test_disk_init_current_mm_transfer_source_v1.py --output /absolute/fresh/metadata
python3 tools/check_disk_init_current_mm_transfer_static_v1.py \
  --compiler /absolute/selected-toolchains/profiles/kernel/compiler-rebuilt-2 \
  --output /absolute/fresh/static
```

The metadata harness permits only named read-only predicate bodies. Its
av_load64 boundary reads registered immutable Python arrays. It refuses every
x86 operation, exported/legacy transfer entry, hardware context checker and
copier, and refuses any unregistered numeric label. It never dereferences a
numeric address. Complete ordinary HIA planner bodies supply plans derived from
the saved runtime105 owners fixture and explicit synthetic variants.

The completed final metadata attempt contains 10 tests, 126 predicate
invocations and 14 ordinary planner invocations. Maximum observed instruction
counts were 795 for a metadata invocation and 1,481,390 for a planner invocation;
the existing 20,000,000-instruction budget is unchanged. Tests cover all six
user roles, two-page and guard prefixes, anonymous pages, reused historical
frames, multiple arenas, every plan word, pending/root/generation/role
refusals, table-as-data rejection, parent topology, identity-before-dereference,
permissions and A/D handling.

The original pinned kernel compiler passed its original read-only identity
validator. Two empty-PATH compilations emitted identical 60,712-byte objects,
SHA-256 `08d92c546811c4de4970be6ad46f8dbc101883b41993bc9057d54fea693cce50`.
The public-symbol adaptation binds all symbol records and unchanged code.
GNU objcopy removes the compiler's empty relocation section and renumbers
sections; these exact changes are recorded. No nonempty relocation or allocated
data is admitted. The relocatable linked object is 60,712 bytes, SHA-256
`d6a38d29066d6981a32e4fb7cda8c7b5952d07e0ec8dd06a3dc9d57559d52a40`,
with no undefined symbols. This is not a complete kernel graph or stack proof.

The evidence retains the first author syntax failure, missing source dependency
on the first test invocation, initial metadata guard omission of the retained
read-only ut_segment helper, and the first static binder's overly strict
assumption about objcopy retaining an empty relocation section. Those original
failures are not rewritten. The HIA candidate bytes did not change after its
first successful authoring.

## Remaining integration obligations

A separately qualified terminal must finish the pending-to-committed state
transition, old mapping/alias and TLB retirement, old-frame release, anonymous
history and heap policy, saved syscall-frame return, and exclusive authority.
The original default runtime and the current-MM candidate remain separate
qualification scopes. No new guest/native campaign or default adoption is
performed by these tools.
