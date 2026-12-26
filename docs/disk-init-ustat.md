# RAM device counters

The [ustat provider](../src/disk_init_ustat.inc.hepta) extends
[file handles](disk-init-file-handle.md) with x86-64 syscall 136.
Device number 1 identifies the RAM filesystem (major 0, minor 1).
The profile writes the 32-byte x86-64 structure with free blocks
at byte 0 and free inodes at byte 8. All padding and legacy name
fields are zero. Unknown devices return EINVAL before the output
address is checked.

The [builder](../tools/build_disk_init_ustat.py) selects the
statfs allocation counters and their private HIA dependencies
directly from the current file provider. This keeps both calls
consistent on unlinked open files, pinned inodes, exhausted
versions, hard links and directory creation. The second name
of a hard-linked file uses a slot until one name is removed.
No additional ABI imports or task bytes are needed.

See Linux [fs/statfs.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/statfs.c).
Other devices, partial fault writes and 32-bit layouts remain
outside this profile. The default build and full Linux
acceptance remain unchanged.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_ustat.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/ustat
~~~

The [campaign](../tests/test_disk_init_ustat.py) checks 7,193
frames and 130 Linux comparisons. Its Linux child verifies
/dev/shm free counts with statvfs around each successful call.
PC and Q35 each verify 28 calls, including paired ustat and
statfs samples, full-page output and saved replay.
