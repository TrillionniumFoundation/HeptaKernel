# Advice for the resident private data page

The [madvise provider](../src/disk_init_madvise.inc.hepta) extends
[resident_pages](disk-init-resident-pages.md) with syscall 28.
MADV_DONTNEED and MADV_DONTNEED_LOCKED discard the previous contents
of the private anonymous data page by eagerly clearing all 4096
bytes. Every subsequent read sees zero until the task writes.
The page stays resident, so this implementation does not model a
transient absence between discard and the first subsequent touch.

The existing mapping satisfies MADV_WILLNEED, MADV_POPULATE_READ
and MADV_POPULATE_WRITE. MADV_REMOVE requires a backing file and
fails with EINVAL. The provider checks the low 32 bits of the advice
argument, start alignment, page rounding, end overflow, empty ranges
and unmapped low addresses. It declines other recognized operations
on nonempty intervals and ranges beyond the private data page.
Changes to VMA policy, general fault handling, page reclamation,
swapping and file mappings remain open. Default profiles and full
Linux acceptance are unchanged.

The reference paths are
[mm/madvise.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/madvise.c)
and the [advice constants](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/asm-generic/mman-common.h).

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_madvise.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/madvise
~~~

The [campaign](../tests/test_disk_init_madvise.py) checks all
misaligned starts and multiple discard lengths. The Linux child
compares 216 direct calls and the complete mapping after each
request. PC and Q35 each check the discarded data, 16 results,
subsequent mincore and msync calls and saved replay.
