# Paging-activate runtime integration

This candidate adds one contract-6 caller to the complete 91-object runtime. It moves CR3-reload and PIC-mask counters, complete status publication, call order and reload-refusal short circuit into `native_disk_init_paging_activate`. All 91 predecessor objects remain in their original link order. The unchanged CR3 and PIC terminal bodies remain separate kernel-profile objects.

The source is prepared for qualification. A released bootcall compiler, successful original component checks, actual image binding, the fixed stack proof and retained guest campaigns are still required. No authored test count is a passing execution receipt.

## Boundary and storage

The caller takes `(observation: mutbuf, expected: u64, candidate: u64, phys_bits: u64) -> u64`. The five machine argument words are the original `paging_reload_state` address, length 32, `pml4`, `pml4` and 32. Its 32-byte argument block follows the existing paging-start success guard. One direct call and one full-RAX guard precede device preparation.

The observation spans the two original 16-byte reload and PIC records. The image observer verifies their exact late-state offsets, adjacency, permissions and separation from the six-page paging allocation and every active stack. The paging root remains the originally admitted, page-aligned allocation below the identity-window limit. Scalar width and root arguments are fixed by actual instruction bytes. The original terminal retains responsibility for checking live CR3 and architectural preconditions.

A reload refusal publishes its complete status and returns before any PIC count or call. A successful reload permits the PIC counter, call and full status publication. Assembly no longer publishes either counter or result. The caller performs no phase transition.

## Whole-object and metadata custody

The new component requires the same released bootcall compiler used by activation-start and the same pinned kernel compiler as the preserved runtime. The runtime builder matches the newly compiled, rename-only original terminal objects to their exact existing objects. Neither original terminal has native ABI metadata; source signatures, compiler receipts, whole original objects and final text establish their custody.

The ordered bootcall inventory now contains exactly activation-start followed by paging-activate. Each caller has one export and two imports. Both original metadata documents are retained in `.hia.babi` in actual link order, with exact eight-byte alignment and no additional padding. The standalone component observers keep their strict single-caller rule.

The versioned runtime composition observer receives this explicit two-object inventory and the complete 92-object native list. The older 91 layer receives the same explicitly supplied context, keeps its own independently authored signature and exact native prefix, and contributes its unchanged ordinary and privileged predecessor proofs. Both final ELF containers bind every original object, metadata byte, export attribute, relocation and complete text body. This remains an explicit runtime extension, with zero additional ordinary prelink graphs and no native mixed-profile gate claim.

## Preserved refusal campaigns

The CR3-refusal guest campaign retains both cases: a stale expected root and an invalid physical width. Its test-only assembly now changes only the corresponding scalar operand in the 32-byte coordinator argument block. Both variants preserve every native object and compare every other allocated image byte to the standard image. They retain the original expected privileged refusal statuses, untouched PIC record and untouched device reservations.

These variants use their own exact operand-difference proof. They cannot satisfy the standard paging-activation binder. The older paging-start, memory-start and boot-policy transport checks remain reusable without silently accepting changed architectural arguments as normal execution.

The retained paging-start and device-preparation static campaigns now mutate the new coordinator boundary. Normal image verification still requires the full paging header, exact activation operands, successful guard and original device preparation/snapshot sequence.

## Required checks

The new `test-disk-init-paging-activate-binding` campaign contains 84 authored rejection controls. It covers sealed predecessor receipts, source closure, original-terminal custody, every argument register/value, direct-call and full-width guard bytes, full native texts and relocations, the second metadata document, exact observation/table layouts and active-stack exclusion.

The independent composition campaign runs against the two production bootcall objects plus its separate validation-only peer. It continues to reject missing, extra, reordered or duplicate metadata and inventories, modified section headers, export attributes and text. Its validation peer is never added to the production image.

The runtime contains 92 native objects and 21 direct native call boundaries in boot assembly. The existing 65,536-byte boot-stack allocation, three-times bound and 4,096-byte reserve remain unchanged. Actual numeric bounds must be recomputed from the exact candidate executable. Guest observations and original privileged terminal success require QEMU.

New targets are:

```text
make test-native-disk-init-paging-activate
make test-disk-init-paging-activate-binding
```

All earlier component, binding, refusal, runtime and stack targets remain required. The candidate also retains the separately supplied import-start stack-lifetime correction and device-prepare compiled-control repair.
