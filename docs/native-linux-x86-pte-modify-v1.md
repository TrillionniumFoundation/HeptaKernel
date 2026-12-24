# Native Linux x86 PTE value construction, modification and PFN recovery v1

The fixed original source is Linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. This slice replaces native **word transformations**, not the authority that owns and installs page tables. The source lock binds exact Linux `pgtable.h`, `pgtable_types.h`, `pgtable-invert.h`, page-size/physical-mask definitions and CC mask accessor. It also composes the already tested native Linux `vm_get_page_prot` snapshot implementation with this new family.

## Original behavior preserved

- `pte_modify`, `pmd_modify` and `pud_modify` retain PFN, old PAT/cache and accessed/dirty bits, special flag, CC mask, and configured SOFT_DIRTY/UFFD bits. The huge form also retains PSE/PAT_LARGE. Check the original supported-PTE mask only for present new protection.
- Preserve the original **PROTNONE PFN inversion**, including the all-zero entry exception. Invert only the PFN mask when transitioning between inverted and non-inverted states; use distinct 4KiB, 2MiB and 1GiB address masks.
- If the old word is writable and the new word is not, move hardware dirty to saved-dirty. If old was not writable and new is writable, move saved-dirty to hardware dirty. Old read-only shadow-stack Dirty=1 is not blindly normalized.
- `pgprot_modify` preserves the change mask but has no PFN inversion, supported-mask massage, or dirty normalization.
- `pfn_pte`, `pfn_pmd`, `pfn_pud` retain the original sequence: shift PFN, invert using the raw protection's nonpresent/nonzero condition, mask with the respective PFN mask, then OR the checked protection. `pte_pfn`, `pmd_pfn`, `pud_pfn` recover PFN using original inversion and leaf-vs-table PSE selection.

These are exact raw-word semantics under x86_64 LP64, native non-paravirtual accessor profile and DEBUG_VM off. Original warning/diagnostic effects are out of scope; the original C wrapper tests values, not live WARN_ONCE sinks. Caller supplies a sampled physical address mask, active CC mask, supported-PTE mask and configuration bits. Arbitrary-word tests exercise the source arithmetic; they do not imply arbitrary entries are valid hardware mappings.

## Native ABI

All arguments and results are u64 machine words.

| Entry family | Ordered input words |
|---|---|
| `native_linux_x86_{pte,pmd,pud}_modify_v1` | old entry, new protection, supported mask, physical mask, CC mask, config |
| `native_linux_x86_pgprot_modify_v1` | old protection, new protection, physical mask, CC mask, config |
| `native_linux_x86_pgprot_massage_v1` | protection, supported mask |
| `native_linux_x86_pfn_{pte,pmd,pud}_v1` | PFN, protection, supported mask, physical mask |
| `native_linux_x86_{pte,pmd,pud}_pfn_v1` | raw entry, physical mask |

Config bit0 enables CONFIG_MEM_SOFT_DIRTY in the change mask; bit1 enables CONFIG_HAVE_ARCH_USERFAULTFD_WP; higher bits do not affect this family. The physical mask is the sampled original `__PHYSICAL_MASK` before size alignment, not pre-truncated PFN bits. PFNs use the original 4KiB page-number unit even for huge entries. Huge constructor callers supply the intended PSE bit and correctly aligned PFN; these pure functions do not validate owner authority or physical alignment as a separate policy.

## Reproduce

```sh
make -f tools/linux_x86_pte_modify_native.mk test-native-linux-x86-pte-modify \
  PTE_COMPILER=/path/to/verified/disjoint/compiler-rebuilt-2
```

Two fresh native compilations with empty PATH must be byte-identical and export the exact 11 functions, no undefined globals, relocations or shared dependencies. Exact original Linux bodies and macros are extracted by the test, compile at GCC O0/O2 for four build profiles, and agree with the HIA and independent integer model. The prior `pgprot` source and object identities are pinned; its native lookup feeds the new native PFN constructor, modification and readback, with the same independent original C chain used as reference. Negative controls change selected native semantics and must be detected by actual execution.

The bounded native composition proves the original protection-template/PFN value algebra together, including private-write COW templates. It is **not** a live Linux mmap/mprotect replacement: state publication, hardware page table ownership, MMU/TLB invalidation, COW fault allocation and concurrency remain future integration gates.
