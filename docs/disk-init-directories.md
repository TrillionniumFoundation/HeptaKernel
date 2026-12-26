# Umask-aware directories in the disk-init guest

The [HIA extension](../src/disk_init_directories.inc.hepta) adds a mutable
directory table beside the two imported regular-file names. It composes
with [task controls](disk-init-task-controls.md) at object 075. The
[builder](../tools/build_disk_init_directories.py) verifies the retained and
task-control objects and checks the context layout before selecting the new
one. The alternate image still has 102 providers.

The [x86-64 syscall table](../tests/linux_reference/preadv_locked/arch/x86/entry/syscalls/syscall_64.tbl)
assigns the syscall numbers. The operation order and allowed permission
bits follow [Linux fs/namei.c](https://github.com/torvalds/linux/blob/master/fs/namei.c),
including vfs_prepare_mode, vfs_mkdir and unlinkat.

| Request | Result within the admitted root namespace |
| --- | --- |
| mkdir (83), mkdirat (258) | Create an empty directory using the lowest free slot |
| rmdir (84), unlinkat (263) with AT_REMOVEDIR | Remove a live directory and clear its entire row |
| stat (4), lstat (6), newfstatat (262) | Report a live directory using the 144-byte x86-64 layout |
| unlink (87), unlinkat with zero flags | Return EISDIR for a directory |
| open (2), openat (257) on a directory | Refuse writes, exclusive creation and unsupported directory descriptors |

A directory keeps the low nine requested permission bits allowed by the
mask in effect at creation, plus a requested sticky bit and S_IFDIR.
Changing umask leaves existing metadata intact. A pristine context has
mask 0022. A directory reports device 1, inode 3 through 10, two links,
block size 4096, owner and group zero. Size, allocated blocks and timestamps
are zero in this profile. Inode numbers can be reused after removal.

## State and limits

The existing root namespace occupies [65600,65696). Eight additional
48-byte directory records occupy [119072,119456) of the same 122880-byte
context, immediately after the task controls. Each record contains a
little-endian mode, a little-endian name length and 32 name bytes with
zero padding. An unused record is entirely zero. Lookup checks the imported
file rows and the directory table before publishing a change. A duplicate
name returns EEXIST even when the table is full. A new name in a full table
returns ENOSPC. Removing a regular file as a directory returns ENOTDIR.

The profile accepts a single component of 1 through 31 bytes in the
4096-byte page at 0x600000. An optional leading slash selects the root and
ignores dirfd. Relative paths use AT_FDCWD. The implementation admits a
complete output range before writing any stat bytes. Other regular-file
lookups continue through their prior providers. Nested paths, dot components,
trailing slashes, directory file descriptors, additional memory windows,
ACLs, timestamp updates, persistent storage and regular-file creation are
outside this profile. All changes assume the single live task and an
exclusive context.

## Verification

Use an unused output directory and the pinned User-view compiler.

```sh
python3 -I -S -B tests/test_disk_init_directories.py \
  --compiler /absolute/path/to/user-views \
  --qemu /absolute/path/to/run-qemu --output build/directory-guest
```

The [test](../tests/test_disk_init_directories.py) checked 4260 complete
native directory frames, all stat output offsets, name and table limits,
malformed rows, slot reuse, stopped-task rejection and the earlier 4771
task-control frames. A separate Linux child made 3584 raw calls inside a
temporary directory. It covered all 512 masks, comparing return values and
directory modes. Host-specific inode numbers, device IDs and times were
excluded from that comparison.

Both PC and Q35 returned from 26 CPL3 syscalls before exit. Both complete
result pages and both saved QMP replays matched. Default image selection
and whole-kernel qualification are unchanged.
