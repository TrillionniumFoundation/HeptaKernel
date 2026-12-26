# statx for live disk-init directories

The [directory statx route](../src/disk_init_directory_statx.inc.hepta)
uses the same name and dirfd probe as newfstatat. Only a live directory
match enters the extended User-view provider at slot 075. Unknown names,
regular files, descriptor queries and the working directory continue to
the [compatibility bridge](../tools/build_disk_init_compat.py) at slot 026.
The [builder](../tools/build_disk_init_directory_statx.py) compiles both
providers in a 102-object alternate guest.

A successful call writes a complete 256-byte
[statx layout](https://github.com/torvalds/linux/blob/master/include/uapi/linux/stat.h).
The returned mask is STATX_BASIC_STATS. Directory modes and inode numbers
come from the same [live table](disk-init-directories.md) as stat and
lstat. A rename or exchange preserves each inode's identity. Imported
regular files use inodes 1 and 2, live directories use 3 through 10 and
the compatibility bridge exports 11 for the working directory.

The R8 output pointer is taken from byte 48 of the saved request. R10
holds the requested mask and RDX holds the flags. The route rejects
STATX__RESERVED, conflicting sync bits and unknown flags with EINVAL.
A destination must fit the entire result inside the admitted user page.
All fields and unused bytes are initialized, including on unaligned
outputs or outputs overlapping the consumed pathname.

The profile uses fixed zero timestamps, a 4096-byte block size and device
0:1. A created empty directory has two links and a size of zero. The working
directory's retained size of 96 bytes describes the imported namespace.
It does not account for live child directories. Extended attributes, birth
time, mount IDs, nested paths and partial copy faults remain outside the
profile.

## Verification

```sh
python3 -I -S -B tests/test_disk_init_directory_statx.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/directory-statx
```

The [test](../tests/test_disk_init_directory_statx.py) covers 4384 direct
directory frames including all output positions. Nine additional requests
verify fallback to slot 026, including descriptor lookup with both an empty
string and a null pointer, missing names, ordinary file sizes, and the root
inode under newfstatat and statx. A separate Linux child compares return
values and modes for 448 raw statx calls on eight temporary directories.
It checks the Linux inode against its own stat result. Host inode numbers
and timestamps are independent of the RAM graph.

Both PC and Q35 returned from 20 CPL3 syscalls and exited with status 42.
The complete user pages and saved QMP replays matched. The workload
queries a live name, an imported regular file, the working directory and
an open descriptor. It also repeats the metadata calls after rename,
exchange, rmdir and close. The default image and whole-kernel acceptance
are unchanged.
