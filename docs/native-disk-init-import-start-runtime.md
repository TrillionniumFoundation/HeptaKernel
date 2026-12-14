# Native import-start runtime integration

The default fixed disk-init image replaces the assembly phase-4 publication,
wrapping import counter increment and direct ext2 import invocation with
native_disk_init_import_start. The caller uses the unchanged complete
ext2_vfs_import object. It publishes phase 4 and increments the existing
counter immediately before entering that owner, preserves all owner effects on
refusal, and forwards the full 64-bit result. It introduces no status field.

This layer appends one object to the verified 87-object predecessor. All 87
object paths, hashes and contents remain fixed, including the complete original
subviews-profile importer. The independent ordinary closure remains two objects,
three ABI records and one rel32 call, admitted at the unchanged capacity 24.
The new caller and the whole original provider are bound in both the ELF64 image
and the ELF32 container. The latter remains 64-bit machine code, not a new
32-bit compiler backend.

## Existing roots and order

| Public root | Exact extent | Existing owner |
| --- | ---: | --- |
| Image, read only | 4,194,304 bytes at 0x800000 | Fixed admitted disk snapshot reservation |
| Request, read only | 107 bytes | Original RX import_request resident root |
| Startup, mutable | 184,240 bytes | [boot_request, boot_stack) |

The startup aggregate retains the phase at offset 48, import count at offset 88,
and original 9,024-byte provider state at offset 74,128. Its unchanged intervals
are [0,48), [56,88), [96,74128) and [83152,184240). The physical proof
requires the original symbols and permissions, the complete request root, the
fixed snapshot reservation [0x7ff000,0xc01000), pairwise disjoint public views,
and exclusion of all four active stacks. A readonly borrow does not make the
snapshot hardware write protected.

The snapshot provider must return zero before import arguments are supplied.
The assembly supplies the three roots, calls the HIA owner, and applies the
original full-RAX refusal guard before exec-start. Exact adjacency rejects
reintroduced assembly phase/count stores, additional result stores and gaps.

Normal builds and readback verification also require the strict snapshot proof:
the original snapshot target must receive address 0x800000, length
4,194,304, first sector 0, sector count 8,192 and poll budget 1,000,000 after
memory admission, paging installation and PIC masking. A separate narrow
transport proof permits explicitly controlled snapshot-operand variants to be
examined without qualifying them as normal runtime images. It still requires
the original snapshot success guard and all import arguments, call and result
guard. Actual disk contents and successful device execution require guest
observation; a static binding cannot establish them.

## Custody and rejection campaign

The predecessor is parsed from its exact SHA-256-bound JSON receipt. The
component report, full source closure, saved inputs, every native object and both
loaded encodings are reread. Retained paging, anonymous-memory and earlier
component campaigns select their preserved receipts rather than pretending
their old layer is the current object count.

The test-disk-init-import-start-binding target checks 78 authored rejection
controls: predecessor custody, exact source inventory, all three argument roots
and sizes, both full-width guards, the direct target, both whole native texts,
strict snapshot operands and target, removed assembly ownership sites, original
root geometry and permissions, every active stack, resident extents and snapshot
reservation bounds. The six snapshot mutations in each encoding retain the
narrow caller binding while the mandatory normal-image snapshot proof refuses
them. This campaign executes no native object or guest.

The test-native-disk-init-import-start target consumes the independent component
host campaign and distinguishes real original-provider calls from observed
C-double imports. It does not replace the full disk, user-entry and runtime
regression matrix.

The final image is reanalyzed under the original 65,536-byte stack reservation,
minimum capacity multiple 3 and additional reserve 4,096. No stack reservation,
policy, provider body, compiler profile or gate capacity is relaxed. Numerical
stack results and guest success are accepted only from the exact built revision;
this source document is not an execution receipt.

This is one bounded assembly-to-HIA migration for the existing single-BSP fixed
process. General scheduling, SMP, execve and complete Linux-kernel replacement
remain outside its qualified claim.
