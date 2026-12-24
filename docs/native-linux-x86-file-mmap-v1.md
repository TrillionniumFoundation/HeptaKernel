# Native Linux x86 file-backed mmap flag-policy fragment v1

Pinned upstream Linux `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. The source lock binds exact `mm/mmap.c`, original file/inode/fop flags, fcntl seals, UAPI mmap and hugepage encoding, and the prior VMA flag providers. This is the selected **file-backed flag-planning fragment** of do_mmap, not a complete syscall or a live file owner. The caller has already performed earlier length/range/address selection and locking checks and supplies the original page-rounded length, file/inode snapshot and effective flags. Successful plans do not themselves perform a file read, VFS mapping callback, mmap_region, LSM, PTE install, COW, or lock/TLB action.

## Original order and distinctions preserved

1. Build effective protection (READ_IMPLIES_EXEC only if the sampled path is not noexec), sampled execute-only pkey, and initial/default VMA flag words using the **actual prior HIA native** prot/flag conversion exports.
2. Check the original maximum mapping size and page offset before type or access checks. Regular/block/socket use LP64 MAX_LFS_FILESIZE even with FOP_UNSIGNED_OFFSET; other unsigned-offset files use the original zero-length-limit convention and unsigned wrap behavior. Other files use ULONG_MAX.
3. MAP_SHARED strips non-legacy flags before falling through to MAP_SHARED_VALIDATE; MAP_SHARED_VALIDATE instead refuses unsupported flags unless FOP_MMAP_SYNC admits MAP_SYNC. Preserve original distinction that the initial VM_SYNC flag conversion precedes this strip. Shared write requires FMODE_WRITE and rejects a swapfile mapping host under CONFIG_SWAP; append-only writable file also denies. Shared read-only file mode clears VM_SHARED and VM_MAYWRITE but retains VM_MAYSHARE.
4. Shared falls through into private access checks: FMODE_READ, noexec rejection of executable VMA and MAYEXEC clear otherwise, original XOR requirement for mmap vs mmap_prepare hooks, then VMA growth refusal. MAP_PRIVATE deliberately does not require FMODE_WRITE for a private-write proposal.
5. Memfd write/FUTURE_WRITE seals: under original MEMFD configuration and a sampled present seal pointer, reject shared writable plans with -EPERM; shared read-only plans lose VM_MAYWRITE; private plan is unaffected. The seal pointer is sampled rather than discovered from a live file.
6. Honor MAP_NORESERVE if policy is not OVERCOMMIT_NEVER, or for a hugetlb file even under strict policy. Return effective map flags and unchanged pgoff.

The exact selected failure statuses are -EOVERFLOW, -EOPNOTSUPP, -EACCES, -ETXTBSY, -EPERM, -ENODEV and -EINVAL. Invalid extents and every failed plan leave the output root unchanged. Callback presence values reflect the original observable bool checks; warning side effects (e.g. both mmap hooks present) are not reproduced or claimed in this value profile.

## Native ABI

Five exports:
- `native_linux_x86_file_mmap_size_max_v1(inode_mode,fop_flags) -> u64`
- `native_linux_x86_file_mmap_ok_v1(inode_mode,fop_flags,pgoff,len) -> bool`
- `native_linux_x86_can_mmap_file_v1(hooks) -> bool` (bit0 mmap, bit1 mmap_prepare; exactly one must be set)
- `native_linux_x86_memfd_seals_mmap_v1(vma_flags,seals,seal_pointer_present,configured,mutbuf) -> u64` (8-byte output flags, -EPERM and -EINVAL preserve output)
- `native_linux_x86_file_mmap_vma_plan_v1(readbuf,mutbuf) -> u64`

Snapshot input is exactly 160 bytes, 20 little-endian u64 words, as follows:

`initial_vm_flags, default_vm_flags, prot, map_flags, pgoff, page_rounded_len, inode_mode, file_fmode, file_fop_flags, inode_i_flags, mapping_host_i_flags, path_noexec_truth, callback_presence_bits, features, sampled_execute_only_key, READ_IMPLIES_EXEC_truth, overcommit_policy_int, seals, seal_pointer_present_truth, hugetlb_file_truth`.

Feature bits are bit0 PKEY build, bit1 sampled OSPKE, bit2 THP build, bit3 SWAP build, bit4 MEMFD_CREATE build. Output is exactly 40 bytes: effective prot, key, proposed VMA flags, effective flags and unchanged pgoff. Input/output are disjoint, byte-unaligned roots are supported. Bounds and flags are interpreted as in the fixed original LP64 source.

## Verification

```sh
make -f tools/linux_x86_file_mmap_native.mk test-native-linux-x86-file-mmap \
  FILE_MMAP_COMPILER=/path/to/verified/disjoint/compiler-rebuilt-2
```

Two empty-PATH native compilations reproduce identical object bytes. The file consumer has precisely two original HIA provider calls, R_X86_64_PLT32 addend -4, to the exact previous VM flag provider object. Linking the two native objects must resolve all symbols and introduce no library dependency. The oracle builds exact extracted original helper and file-policy source fragments under all sixteen PKEY/THP/SWAP/MEMFD configurations at GCC O0/O2, and the independent integer model agrees. Guarded buffers, all eight alignments, malformed shape, original refusal precedence and ten compiled semantic mutants are checked. Accepted file plans feed previous actual native pgprot/PTE/PFN composition, compared independently against the exact C chain; rejected plans never continue to the template. This is native value-path evidence, not full physical file mapping acceptance.
