# RAM page cache statistics

The [cachestat provider](../src/disk_init_cachestat.inc.hepta)
extends [accounting](disk-init-accounting-ops.md) with x86-64
syscall 451. Each nonempty RAM file occupies one resident 4 KiB
page. Every valid range starting within that page covers it,
including length zero and ranges starting after the last byte of
a short file. A range starting in a later page covers no resident
page. The provider checks the entire 16-byte range before publishing
the 40-byte result. It selects the live size by inode through the
existing file descriptor validator.

The single task owns these files. The RAM graph does not track
separate writeback, dirty or eviction states, so those counters
remain zero. The profile does not model sparse backing, larger files,
disk page replacement, additional users or hugetlbfs. The default
profile and full Linux acceptance are unchanged.

See Linux [mm/filemap.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/filemap.c)
and [include/uapi/linux/mman.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/linux/mman.h).

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_cachestat.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/cachestat
~~~

The [campaign](../tests/test_disk_init_cachestat.py) checks the
full input and output offset ranges, duplicate descriptors,
reversed inode mappings and damaged file graphs. The Linux child
compares 960 calls on written or truncated memfd objects. PC and
Q35 each check 22 returns, the complete page and saved replay.
