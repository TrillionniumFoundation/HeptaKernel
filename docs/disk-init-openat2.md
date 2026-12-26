# Existing-file openat2 for disk-init

The [openat2 provider](../src/disk_init_openat2.inc.hepta) handles
x86-64 syscall 437 in the optional slot 075 profile. It reads all
three 64-bit open_how fields from the 4096-byte user page. The
[Linux 6.18 handler](https://github.com/torvalds/linux/blob/v6.18/fs/open.c)
is the comparison point for the version-zero size, flag checks and
error ordering in the Linux child.

A size below 24 returns EINVAL. Sizes above a page and nonzero extension
bytes return E2BIG. All bytes must lie within the user page. The profile
checks invalid scope combinations, unknown flag bits, and mode bits before
reading the pathname. AT_FDCWD and one-component absolute paths use the
existing RAM namespace. BENEATH rejects absolute paths. IN_ROOT evaluates
the directory descriptor even for absolute paths. All admitted entries
are resident and the namespace has no symlinks or mount crossings.
CACHED with creation or truncation returns EAGAIN.

For an existing regular file, the current mode determines read and write
access. O_TRUNC requires write permission even for an O_RDONLY request.
O_CREAT on an existing inode leaves its mode intact. Adding O_EXCL
rejects an existing file with EEXIST. The provider writes an openat
request to a separate packet and calls the existing native VFS opener.
This preserves the original syscall capture, descriptor generations,
executable pins, O_CLOEXEC, O_APPEND and the ordinary truncation logic.

Creating a missing file, opening a directory, multi-component traversal,
O_PATH, O_NOFOLLOW and additional status flags remain outside this
profile. It rejects unsupported operations explicitly. The tests target
the two imported files, a single owner and a single user page. The
default provider and whole-kernel acceptance remain unchanged.

## Verification

```sh
python3 -I -S -B tests/test_disk_init_openat2.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/openat2
```

The [campaign](../tests/test_disk_init_openat2.py) varies every possible
structure starting offset, checks extension bytes, malformed pointers
and all six resolve bits. The native checks compare the complete saved
frame, open request packet, graph, namespace, context and user page.
An isolated Linux child compares openat2 results, inode identity, sizes
and fcntl flags in a temporary directory. The PC and Q35 programs check
descriptor reuse, append visibility, permission changes and truncation
through an alias. Each run checks the full page and saved QMP replay.
