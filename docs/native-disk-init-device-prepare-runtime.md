# Native device-preparation runtime integration

The fixed disk-init image delegates the device-context clear, initialized flag,
phase 3 publication and snapshot counter increment to
native_disk_init_device_prepare. This ordinary HIA owner has no imports. It
validates both exact root lengths before reading or writing either root, clears
all 256 context bytes, writes initialized=1 at runtime offset 144, publishes
phase=3 at offset 16, and increments the snapshot count at offset 48 with u64
wrapping arithmetic. Bytes outside those three runtime fields remain unchanged.

The assembly clear loop and three publications are removed. In their place,
assembly supplies two original roots, calls the owner and applies a full-RAX
refusal guard before the unchanged snapshot arguments and provider. The logical
publication order is retained; identical intermediate instruction timing or
atomic publication is not claimed.

The layer appends one object while preserving all 89 predecessor object paths,
hashes and bytes. Its independent ordinary graph is one object, one ABI record
and zero rel32 calls, admitted at the unchanged capacity 24. The whole new native
text is bound in both final ELF encodings. The original snapshot, device and
privilege providers remain inside the preserved predecessor.

## Existing physical roots

| Root | Exact extent | Provenance |
| --- | ---: | --- |
| Runtime, mutable | 512 bytes at 0x400070 | Existing exec_fetch_context/runtime_state resident root |
| Context, mutable | 256 bytes at 0x5f0000 | Existing admitted device-context reservation [0x5ef000,0x5f1000) |

The physical proof requires the exact runtime aliases, extent and writable
PT_LOAD, the fixed device reservation and unaffected identity window, disjoint
public views, and exclusion of all four active stacks. The context is outside
every resident kernel root and kernel PT_LOAD. It remains a reserved device
workspace, not a new resident allocation or dynamically acquired page.

Runtime bytes [0,16), [24,48), [56,144) and [152,512) are preserved. The unused
surrounding device reservation is outside the supplied 256-byte root. No device
I/O or privileged operation is performed by this owner.

## Prerequisite and snapshot proofs

The narrow preparation binder checks the exact 22 argument bytes, direct native
call, full-width refusal guard and adjacency from PIC success to preparation
and from preparation success to the original 23-byte snapshot arguments.
Removed assembly clear/flag/phase/count sites and inserted publication gaps are
rejected.

Normal-image verification additionally requires the original memory-admission,
first-claim, paging, CR3 reload and PIC call targets and their existing status
guards. All must precede preparation. The strict snapshot binding now requires
that preparation call and successful guard as well as its original address,
length, sector and polling operands. Actual E820 admission, device effects and
snapshot contents still require native guest observation.

The older narrow import binder stays independent of these normal-image
prerequisites so controlled refusal variants can retain their own byte and
native-text evidence. Such variants do not satisfy the mandatory normal-image
prerequisite proof.

## Custody and authored controls

The exact predecessor JSON receipt, complete source inventories, saved input
copies, all objects and both final images are reread. The retained descriptor,
import and paging campaigns select their preserved layer receipts; only current
runtime object-count assertions move to 90.

The test-disk-init-device-prepare-binding target contains 74 authored rejection
controls. They cover predecessor/source custody, both root arguments, call and
guard bytes, whole owner text, all admission/claim/paging/CR3/PIC boundaries,
strict snapshot dependency, removed assembly publications, root extents and
permissions, all four stacks, device reservation bounds and kernel/device
overlaps. Prerequisite mutations retain the narrow preparation and import
transport proofs while the strict normal-image proof refuses them. This
campaign performs no native or guest execution.

The independent test-native-disk-init-device-prepare host target covers the
ordinary owner's actual complete-root effects, shape refusal and compiling
semantic controls. It has no external-import observer because the owner has no
imports. Full integrated acceptance remains with the complete runtime matrix.

The final linked image is reanalyzed against the original 65,536-byte stack,
minimum capacity multiple 3 and additional reserve 4,096. No compiler, profile,
provider, gate capacity or stack policy is relaxed. Numerical stack and boot
results belong to the exact executed revision, not this source description.

General scheduling, SMP, execve, the 32-bit bootstrap and full Linux-kernel
replacement remain outside this bounded migration.
