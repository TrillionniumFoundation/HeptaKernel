# Terminal user-access deactivation v1

This native HIA owner follows the real single-process exit path after the
complete callback owner publishes terminal phase 16. It removes user access
from the current address space while retaining every physical allocation,
allocator claim, active kernel stack and descriptor root. The source has
compiled twice to identical objects; integrated guest qualification is pending.

## Boundary and ownership

The current image has one low-half PML4 entry with user permission and one
supervisor-only high-half mirror, both referencing the same PDPT. The operation
validates that complete 512-entry PML4 shape, changes the low entry from flags
7 to flags 3, and reloads actual current CR3. No present PML4 entry then grants
CPL3 access. Lower page tables, kernel addresses and pages remain owned.

This ancestor permission also covers the low user-copy aliases; removing only
the separate user PDPT branch would leave those aliases enabled. Supervisor
mappings, including the current syscall stack, remain usable. The operation
performs no PMM free, page scrub, claim revocation, frame-root reset, fresh task
publication or address-space reactivation.

Exactly one BSP must exclusively own all roots through return. Native admission
checks the APIC-base BSP bit and IF=0. These checks do not prove absence of other
processors, NMI reentry or PTE writers. Those exclusions remain caller premises.

## Native interface

The scalar kernel profile exports `f0`, renamed at link time to
`native_disk_init_exit_deactivate_v1`. Six u64 arguments identify runtime,
process, table and receipt storage, followed by the declared kernel low and
high bounds. Their complete mapped extents are 512, 32, 24,576 and 64 bytes.
Numeric admission checks alignment, bounds and all six pairwise nonoverlap
relations. Final image binding must establish actual backing and exclude all
active kernel stacks from the receipt.

Admission requires IF clear, BSP, CR0 PE/WP/PG, CR4 PAE, EFER LME/LMA/NXE,
and CR4 PGE/PCIDE/LA57 clear. It rejects unsupported global-page and PCID
configurations instead of assuming a same-root reload flushes them. Process
state must be 1, cleanup successful, status a canonical low byte, and the
terminating syscall 60 or 231. Runtime phase 16 must contain the same status
and syscall. The receipt must be entirely zero and actual CR3 must match the
table base.

PML4 slots 0 and 256 must point to table base + 4,096 with flags 7 and 3.
Only the defined accessed bit may vary; every other slot must be zero. Native
code clears the low entry's U/S bit, fences the stores, reloads CR3, and checks
the complete PML4 again with flags 3 in both present entries. It publishes the
receipt magic last. Two 32-bit MMIO operations implement each word access;
neither individual words nor the sequence are claimed atomic.

With PGE and PCIDE disabled, leaf global bits cannot preserve a usable global
translation across this reload. No leaf G bit changes. Enabled global pages or
PCID require a separately qualified flush contract.

| Result | Meaning |
| ---: | --- |
| 0 | User access removed, local reload completed, receipt published |
| 2 | Post-mutation verification failed; fail-stop without rollback |
| 6 | Mode, geometry, nonoverlap or terminal-state admission failed |
| 9 | Actual CR3 or complete PML4 inventory differs |
| 16 | IF set |
| 17 | Receipt not entirely zero |

All admission refusals precede explicit writes to the four declared input
roots. Native calls still use their checked kernel stack. A repeat with the published
receipt refuses; there is no reset or implicit retry API. The eight receipt
words are `HKXIT001`, version 1, table address, old low entry, new low entry,
process address, runtime address and post-reload CR3. Runtime/process bytes
and allocator metadata remain unchanged.

## Additive caller and evidence

The new caller derives from the unchanged complete-v1 caller by inserting a
native call after `process_exit`'s CLI and before its halt. It adds one separate
64-byte BSS receipt. Removing that exact insertion and storage suffix restores
the whole original file. No original callback owner, assembly, provider,
compiler profile or default selection is changed.

Two actual empty-PATH runs of the pinned kernel compiler produced identical
13,048-byte objects, SHA-256
`b6ad31d1c78fd3802ba1a1fe5fe566c2524526b8e6766d5c54b345e4bb139e74`,
with return code 0 and empty stderr. This is compilation evidence only.
The caller assembles and its deterministic whole-file inverse passes.

Integrated image binding, receipt allocation, full stack proofs, actual CPL3
exit followed by native deactivation, stopped page-table/CR3 observations and
refusal controls remain pending. Physical permission/reload observations will
be distinguished from an attempted post-deactivation CPL3 return/fault test.
No such fault test has run in this batch.

## Architecture reference

The permission and invalidation contract follows Intel's
[Software Developer's Manual, Volume 3A, December 2024](https://cdrdv2-public.intel.com/843856/253668-sdm-vol-3a-dec-24.pdf),
sections 5.6 and 5.10.4. Page access depends on permissions at every controlling
paging level. The local CR3 reload has the required invalidation scope under
this owner's explicit PGE/PCIDE exclusions. These architectural rules support
the implementation; they do not replace an actual post-deactivation CPL3
fault test or establish cross-processor invalidation.
