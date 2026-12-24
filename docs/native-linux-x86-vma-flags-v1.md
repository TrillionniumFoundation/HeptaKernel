# Native Linux x86 VMA flag and permission planning v1

Pinned Linux source `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. This slice implements pure transformations from the original x86 mman/pkey headers, pkey override source, VMA bitmap helpers, and selected original mmap/mprotect flag-policy fragments. It does **not** implement complete mmap/mprotect syscalls or modify any live VMA/page-table owner. Original full syscall addressing, growth-range checks, file gates, locks, LSM callbacks, mmap_region and memfd/seal decisions remain separate.

## Preserved behavior

- `calc_vm_prot_bits` maps PROT_READ/WRITE/EXEC and, under the original PKEY build configuration, the low four pkey bits to the original VMA positions. `calc_vm_flag_bits` maps GROWSDOWN, LOCKED, SYNC and MAP_STACK to VM_NOHUGEPAGE only for the THP build profile. Arch validate-prot accepts only PROT_READ/WRITE/EXEC/SEM, after original outer growth bits have been stripped.
- `mm_pkey_is_allocated` checks the actual sampled allocation bitmap: the x86 OSPKE limit is 16 vs 1, negative/out-of-range keys fail, the execute-only reserved key is excluded, and a no-PKEY build accepts key0 only. The key override preserves explicit keys, samples the original execute-only allocation result for execute-only protection, restores default key when leaving the dedicated execute-only VMA, otherwise inherits the old key; OSPKE-disabled builds use default key. It does not allocate a real key or change PKRU.
- The mprotect plan preserves original ordering: valid protection and allocated explicit key, READ_IMPLIES_EXEC bounded by old VM_MAYEXEC, pkey override, old access/PKEY clear, new access flags, VM_MAY permissions, MDWE denial. A rejected plan never publishes an output buffer.
- The anonymous mmap plan preserves the original selected flag fragment: personality read-implies-exec, effective sampled execute-only key, initial/default flags and MAYREAD/MAYWRITE/MAYEXEC, anonymous MAP_SHARED vs MAP_PRIVATE vs MAP_DROPPABLE, growth restrictions, droppable noreserve/wipe-on-fork/dontdump, and MAP_NORESERVE subject to strict overcommit. Shared pgoff is zero; private/droppable uses selected addr >> 12. Unknown anonymous MAP_TYPE fails. This is not a claim that the preceding syscall checks or downstream mmap_region authorize this mapping: in particular the original earlier mlock/length/address checks and later MDWE/security/physical ownership gates are not repeated in this selected anonymous fragment.

## Native ABI

All scalar words and plan fields are u64 little-endian. The feature word uses bit0 for original PKEY build enablement, bit1 for sampled CPU OSPKE, and bit2 for the original THP build profile. Higher feature bits are ignored. PKEY arguments corresponding to original C int are low32 with signed interpretation. The two borrowed buffers must be disjoint; byte-unaligned buffers are supported.

Scalar entries:
- `native_linux_x86_calc_vm_prot_bits_v1(prot,pkey,pkey_config)`
- `native_linux_x86_calc_vm_flag_bits_v1(flags,thp_config)`
- `native_linux_x86_arch_validate_prot_v1(prot)` -> bool
- `native_linux_x86_override_mprotect_pkey_v1(old_flags,old_exec_key,prot,requested_key,sampled_exec_key,features)`
- `native_linux_x86_mdwe_deny_v1(old_flags,new_flags,mdwe_enabled)` -> bool
- `native_linux_x86_mm_pkey_is_allocated_v1(key,old_exec_key,allocation_map,features)` -> bool

`native_linux_x86_mprotect_vma_plan_v1(readbuf,mutbuf)`: 72-byte input consists of old flags, protection (outer growth bits already removed), requested key, old dedicated exec-only key, sampled execute-only allocation result, features, READ_IMPLIES_EXEC personality truth, MDWE truth, sampled allocation bitmap. The 24-byte output is effective protection, effective key, proposed flags. Returns 0, -EINVAL, or -EACCES.

`native_linux_x86_anon_mmap_vma_plan_v1(readbuf,mutbuf)`: 72-byte input consists of initial VMA flags, mm default VMA flags, requested protection, mmap flags, already-selected address, sampled execute-only allocation result, features, READ_IMPLIES_EXEC truth, overcommit policy C int. The 32-byte output is effective protection, effective key, proposed flags and pgoff. Returns 0 or -EINVAL in this selected x86_64 fragment. No earlier address, length, file, mlock, or downstream installation acceptance is conveyed.

Malformed extents return the raw word for -EINVAL, with output unchanged. Every plan refusal leaves all output bytes unchanged. A successful plan is still a proposal, not authority to install.

## Reproduce

```sh
make -f tools/linux_x86_vma_flags_native.mk test-native-linux-x86-vma-flags \
  VMA_COMPILER=/path/to/verified/disjoint/compiler-rebuilt-2
```

The test locks original mman/pkey/VMA/mmap/mprotect source data, extracts original functions and exact selected C snippets, then compiles them at GCC O0/O2 in all four PKEY/THP profiles. Two empty-PATH actual native HIA compiler processes yield identical ET_REL bytes, the eight exact public exports, no undefined globals, relocations or shared dependencies. A separate integer oracle verifies scalar and plan results; byte guards, all eight alignments, malformed extents, exact denied output and eight executable semantic mutants are checked.

For the composed value path, prior native pgprot and PTE implementations are recompiled at their fixed object hashes. Successful VMA plans feed actual native protection lookup, PFN constructor, modification and readback; the exact original C chain is also executed. Rejected mprotect chains do not continue to any protection template. This establishes a bounded native original-equivalent value plan and connection; it is not full live kernel or hardware page-table acceptance.
