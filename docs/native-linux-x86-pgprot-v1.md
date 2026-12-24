# Native Linux x86 page-protection template v1

The fixed upstream Linux source is `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, `arch/x86/mm/pgprot.c` blob `dc1afd5c839de0af43498191e64ba415c5268d38`. The checked source lock also binds the original VMA bit definitions, PTE/protection macros, CC vendor enum and `cc_mkenc`, AMD vTOM bit and SME configuration macros. The native implementation follows the original 16-entry protection map, actual vendor-dependent encryption-map transformation, PKEY extraction, SME OR and the supported-PTE mask conditional on **present after encryption**.

Notable distinctions:
- Private write is a COW template (`PAGE_COPY` or `PAGE_COPY_EXEC`), not a writable PTE. Shared write sets RW. No-access uses the original accessed + PROTNONE (global-bit encoding), without PRESENT. Execute-only is a template; this is not a proof that the broader VMA or architecture enforces execute-only access.
- The map-encryption update is **not generally OR**. Original AMD without vTOM sets the CC bit; AMD with vTOM and Intel clear it; NONE/unknown preserves the value. `vm_get_page_prot` separately applies the original SME OR when configured; the supported mask is applied only to a present word after that step. The explicit map state supports repeated original updates.
- The current bounded `disk_init_anon_map.hepta` and `guest_anon_map.hepta` admit a different syscall envelope: private anonymous flag 0x22, fixed address/offset, bounded length, and execute-only prot4 refusal. Current coverage explicitly leaves general VMAs, shared mappings and COW unqualified. Replacing its immediate owned-page permissions with the Linux COW template without its missing fault/ownership mechanism would be incorrect. No existing owner or page-fault implementation is modified by this slice.

## Snapshot ABI

All map words are little-endian u64. Mutable roots are caller-owned; buffers must be disjoint and can be byte-unaligned.

| Entry | Inputs | Result |
|---|---|---|
| `native_linux_x86_pgprot_map_init_v1` | 128-byte mutable map | 0, writes exact original 16 entries |
| `native_linux_x86_pgprot_map_encrypt_v1` | raw vendor low32 (0 none/1 AMD/2 Intel), raw SEV status (vTOM is bit3), CC mask, 128-byte mutable map | 0, updates the 16 words using original CC semantics |
| `native_linux_x86_vm_get_page_prot_v1` | 168-byte read-only snapshot and 8-byte mutable output | 0, writes selected protection word |

The 168-byte snapshot is 16 map words followed by raw `vm_flags`, `sme_me_mask`, `__supported_pte_mask`, PKEY-profile selector (0/1) and SME-profile selector (0/1). Selectors model the original compiled configurations, not guest-controlled hardware capability. Invalid extents or selectors return the raw word for -EINVAL without modifying any output. Map encryption NONE/unknown has identical final words to the original loop; this is not a volatile write-trace equivalence.

## Native gate

```sh
make -f tools/linux_x86_pgprot_native.mk test-native-linux-x86-pgprot \
  PGPROT_COMPILER=/path/to/verified/disjoint/compiler-rebuilt-2
```

Two fresh native compiler processes run with empty PATH. Their ET_REL bytes must be identical, exact export set, no undefined global symbols, no relocation and no linked shared-library dependencies. The C oracle compiles exact extracted Linux table and functions at GCC O0/O2 for four PKEY/SME profiles, with pinned macro expressions and narrow sampled environment shims. Separate integer reference, byte guards, all eight alignments, malformed extents/selectors, six executed semantic-difference mutants and full 16×16 access/PKEY cross-product are checked. The full map state is compared for each CC transition.

The result is a native protection-template implementation and bounded state transformation, not a live PTE installation, CPU encryption-configuration proof, TLB shootdown, hardware fault/COW qualification, or whole-Linux acceptance.
