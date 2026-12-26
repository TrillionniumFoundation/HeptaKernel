# Dense RAM fallocate for disk-init

The [HIA extension](../src/disk_init_fallocate.inc.hepta) handles x86-64
fallocate (285) at the User-view provider. The [builder](../tools/build_disk_init_fallocate.py)
uses the [canonical 9024-byte graph](../src/x86_vfs_exec_io_syscalls.hepta)
and reuses the existing descriptor, alias, inode, executable-pin and
write-access checks. It also reuses the gap-zeroing and little-endian
metadata helpers. The guest retains the same object count, root geometry
and RAM graph.

The [Linux handler](https://github.com/torvalds/linux/blob/master/fs/open.c)
and [mode definitions](https://github.com/torvalds/linux/blob/master/include/uapi/linux/falloc.h)
guide validation. The descriptor and mode use their low 32 bits. Position
and length retain all 64 bits. A closed descriptor returns EBADF before
range checks. A negative position or nonpositive length returns EINVAL.
Unsupported bit combinations return EOPNOTSUPP. The implementation checks
write access before enforcing the per-inode maximum of 4096 bytes.

| Mode | Effect |
| --- | --- |
| 0 | Extend through the end of the range and zero newly exposed bytes |
| KEEP_SIZE | Retain the existing size and data within the already reserved RAM page |
| ZERO_RANGE | Clear the requested interval and zero any gap when extending the file |
| ZERO_RANGE with KEEP_SIZE | Clear only the intersection with the visible file |

Each inode owns a full data page from import onward. Reservations inside
that page need no allocator changes. A positive mutation advances the inode
generation once after preflight. An operation with no visible effect needs
no new generation. Failure to advance the generation returns EOVERFLOW
without changing any byte. Descriptors, open descriptions, offsets, status
flags, the other inode and the executable pin are preserved. Hole punching,
extent movement, filesystem persistence, notifications and quota accounting
are outside this dense representation.

The [User-view registry](../tools/disk_init_usercopy_profiles.py) exposes
five cumulative profiles for slot 075. The task, directories, rename,
directory-statx and fallocate entries each provide a source composer, a
compiler and a checked object digest. The fallocate builder explicitly
selects the last entry and pairs it with the compatibility bridge at 026.

## Verification

```sh
python3 -I -S -B tests/test_disk_init_fallocate.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/fallocate
```

The [test](../tests/test_disk_init_fallocate.py) checked 4484 full native
requests, including aliases, reverse inode order, read-only descriptors,
bad pins, stale generations, size limits and zero-range clipping. The
earlier directory and task checks ran on the same library. An isolated
Linux child compared 770 calls against a temporary file on ext4, including
returned errors, complete contents, file sizes and unchanged offsets. The
test probes the output filesystem and reports reduced coverage when that
filesystem lacks ZERO_RANGE.

PC and Q35 each completed 27 returning CPL3 syscalls and one exit. The
workload grew a file through a duplicate descriptor, checked the new size
by statx on the duplicate descriptor and path, read back the modified ranges
and checked its shared seek position. The complete pages and both saved
QMP replays matched. Default image selection and full Linux qualification
are unchanged.
