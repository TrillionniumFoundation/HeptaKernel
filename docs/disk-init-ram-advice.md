# File synchronization and cache advice on resident RAM files

The [RAM advice profile](../src/disk_init_ram_advice.inc.hepta)
extends [descriptor queries](disk-init-fd-queries.md). Every completed
write in this single-task filesystem already resides in the inode
buffer. The model has no outstanding writeback, backing device or
evictable second copy. A successful synchronization completes at that
RAM boundary. It offers no durability across reboot.

The shared descriptor lookup checks the live file and validates the
entire RAM file graph before handling any of the six calls.

| x86-64 syscall | Accepted behavior |
| --- | --- |
| 74 fsync, 75 fdatasync | Complete on a validated resident file |
| 306 syncfs | Complete for the resident filesystem containing the open file |
| 277 sync_file_range | Accept flags 0 through 7 and a nonnegative signed range with a representable end |
| 221 fadvise64 | Accept the six Linux advice values and nonnegative lengths |
| 187 readahead | Require read access before checking the length |

The checks follow [Linux synchronization](https://github.com/torvalds/linux/blob/v6.18/fs/sync.c),
[read-ahead](https://github.com/torvalds/linux/blob/v6.18/mm/readahead.c)
and [advice for files without backing storage](https://github.com/torvalds/linux/blob/v6.18/mm/fadvise.c).
Advice leaves data and offsets intact. Invalid descriptors fail before
argument checks. The default image and full Linux acceptance remain
unchanged.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_ram_advice.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/ram-advice
~~~

The [campaign](../tests/test_disk_init_ram_advice.py) compares Linux
memfd handles opened for each access mode through /proc/self/fd. It
checks the entire saved frame, user page and file state across signed
boundaries, overflow, invalid flags, aliases and malformed file graphs.
PC and Q35 also exercise reads after writes on named and anonymous files.
