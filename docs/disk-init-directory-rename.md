# Directory rename in the disk-init guest

The [HIA provider](../src/disk_init_directory_rename.inc.hepta) extends the
[bounded directory table](disk-init-directories.md) with rename (82),
renameat (264) and renameat2 (316). It uses the existing slot 075, task
liveness checks, register capture and return sequence. The [builder](../tools/build_disk_init_directory_rename.py)
reproduces the directory provider before adding the new route. The context,
user page and other 101 providers are unchanged.

Both names must address a single root component, either absolute or
relative to AT_FDCWD. The saved arguments preserve both 64-bit pointers.
Directory descriptors and flags use the low 32 bits. The
[x86-64 numbers](../tests/linux_reference/preadv_locked/arch/x86/entry/syscalls/syscall_64.tbl)
and the Linux [filename_renameat2 and vfs_rename handlers](https://github.com/torvalds/linux/blob/master/fs/namei.c)
guide the dispatch and flag checks.

| Operation | Directory state after success |
| --- | --- |
| Ordinary move to an unused name | Only the source name changes, even in a full table |
| Replace an existing empty directory | The target slot becomes free and the source takes its name |
| RENAME_NOREPLACE | A preexisting destination returns EEXIST with both rows intact |
| RENAME_EXCHANGE | The two slots exchange their length fields and padded names |
| Same source and destination | No change, except NOREPLACE returns EEXIST |

The lookup validates both paths and both slots before borrowing the
384-byte directory table for mutation. A move keeps the source inode
number and mode. Replacement clears all 48 bytes of the previous target.
Exchange leaves both modes and inode numbers attached to their original
slots. A missing exchange peer returns ENOENT. Unsupported flag combinations
return EINVAL. Whiteouts, moves of the imported regular files, directory
descriptors, nested paths, dot components, root renames and cross-mount
moves remain outside this single-task profile.

## Verification

```sh
python3 -I -S -B tests/test_disk_init_directory_rename.py \
  --compiler /absolute/path/to/user-views \
  --qemu /absolute/path/to/run-qemu --output build/directory-rename
```

The [native tests](../tests/test_disk_init_directory_rename.py) compare
all bytes in the three roots and their canaries. They cover 2208 frames,
including every pair of supported name lengths for both replacement and
exchange, a full table, high register bits, malformed rows and pointer
faults. The previous 4260 directory and 4771 task-control frames run on the
same library. An isolated Linux child matched 250 raw rename calls in a
temporary directory. It checked the resulting names, inode identities
and modes after each call.

PC and Q35 each ran 21 returning CPL3 syscalls and one exit. Their complete
pages confirmed both identities after exchange, removal of the old name,
the surviving inode after replacement and reuse of the released slot.
Both saved QMP replays passed. The default image and whole-kernel
qualification remain unchanged.
