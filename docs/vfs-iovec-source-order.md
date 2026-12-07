# Bounded vectored RAM I/O: fixed-source contract

This document records the audited source contract. The executed native and guest
results, exact interface, and limits are in [the vectored I/O qualification](vfs-guest-iovec.md).
Neither document claims full Linux acceptance.

The source target is the repository lock's Linux 7.3.4 commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. The host oracle records its actual
kernel version separately. The profile is native x86-64, four-level user virtual
addresses, no LAM, ordinary seekable RAM files, and one captured 4096-byte user
window. The existing two-inode, eight-descriptor/OFD graph and 4096-byte backing
capacity remain explicit limits.

## Order that the implementation must preserve

1. `do_readv` / `do_writev` obtain the FD before `vfs_readv` / `vfs_writev` check
   its readable/writable mode. Only then is `import_iovec` called. A bad FD or
   wrong open mode therefore precedes an invalid vector pointer or count.
2. The imported count is an unsigned 32-bit value. Zero vectors do not touch the
   vector pointer. More than `UIO_MAXIOV` (1024) returns `EINVAL`.
3. `copy_iovec_from_user` checks the whole table's address *range*, then fetches
   each length before its base pointer. It checks the signed length only after
   both fields have been fetched. An earlier negative length can therefore win
   over an unmapped later table entry. A missing base word can win over the
   negative length in that same entry. Range validation does not prove mapping.
4. All entries are imported before the data-pointer address-range pass. A later
   negative length can therefore win over an earlier invalid data address.
   Each data pointer is range-checked even for a zero-length segment.
5. The single-vector `ITER_UBUF` path clamps its length to `MAX_RW_COUNT` before
   `access_ok`; the multi-vector path checks each original range before capping
   the running total. `MAX_RW_COUNT` is `INT_MAX & PAGE_MASK` (0x7ffff000 here).
6. A total of zero returns zero before `rw_verify_area`. Otherwise that function
   checks the original file position against the full imported total, including
   when an append write will later select the inode's end.
7. After import, EOF can stop a read before any data copy. A copy fault after a
   positive prefix returns that positive count and advances the shared OFD
   cursor by the count. It must not turn into an all-or-nothing error. An import
   failure, in contrast, transfers nothing.

Primary sources:

- [fs/read_write.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/read_write.c): `do_readv`, `do_writev`, `vfs_readv`, `vfs_writev`, `rw_verify_area`.
- [lib/iov_iter.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/iov_iter.c): `copy_iovec_from_user`, `iovec_from_user`, `__import_iovec_ubuf`, `__import_iovec`, `import_ubuf`.
- [include/uapi/linux/uio.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/linux/uio.h): native `struct iovec`, `UIO_FASTIOV`, `UIO_MAXIOV`.
- [include/linux/fs.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/fs.h): `MAX_RW_COUNT`.
- [arch/x86/include/asm/uaccess_64.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/include/asm/uaccess_64.h): `valid_user_address`, `__access_ok`.
- [arch/x86/kernel/cpu/common.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/kernel/cpu/common.c): `USER_PTR_MAX` initialization.
- [arch/x86/include/asm/page_64.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/include/asm/page_64.h): `task_size_max`, including the four-level `(1 << 47) - PAGE_SIZE` limit used by this profile.
- [mm/filemap.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/filemap.c): `generic_perform_write` short-copy retry and positive `written` precedence.
- [mm/shmem.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/shmem.c): tmpfs write iteration.

## Publication design

The existing HIA owner's phase-zero scalar plan with count zero supplies only
FD/mode admission and the current inode/OFD view. It must not publish a zero-size
write or advance any version. The new HIA module imports from the captured user
page and computes the reachable positive prefix. An inaccessible later segment
does not discard that prefix. Only the selected prefix is passed to the existing
RAM transaction and canonical owner, after checking cursor overflow against the
full logical count.

The read preview is private. A second HIA pass recomputes and binds the complete
plan before scatter, including unused plan bytes, and uses the imported vector
copy so a read destination may overlap the original vector table. Canonical
publication occurs only after that validation. The existing owner still checks
the full scalar transaction and its identity/version witnesses. A successful
read then copies the private page to the actual owned user window.

Fully imported vectors naturally fit at most 256 entries in this one-page
profile, but counts through 1024 are walked in order until the real bounded table
access fails. The implementation must not invent an `EINVAL` limit at 8 or 256.
Transfers beyond the finite backing capacity, addresses outside the captured
window, dynamic mapping changes, other file types, allocation failures, signals,
asynchronous I/O, five-level paging and general VFS coverage are not claimed.
