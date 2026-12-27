# Non-cloning open_tree root descriptors

The optional open_tree profile handles x86-64 syscall 428 for the live
RAM root. It accepts the root slash, a dot relative to AT_FDCWD or a
root descriptor, and the empty name with AT_EMPTY_PATH. The supported
flags also include OPEN_TREE_CLOEXEC, AT_SYMLINK_NOFOLLOW and
AT_NO_AUTOMOUNT. The operation returns a path descriptor in the existing
descriptor table. A duplicate refers to the same open description.

The [HIA provider](../src/disk_init_open_tree.inc.hepta) shares the
ordinary root allocator. It records O_PATH in the first word of the
private storage of a root descriptor. The word is reset when the
hidden inode is reallocated. F_GETFL reports O_PATH and F_GETFD
observes each descriptor's close-on-exec flag. fstat and fchdir consult
the root identity. A frame guard rejects reads, writes, seeks, directory
enumeration and several other file operations with EBADF. It checks the
live object and its root tag before interpreting the marker.

This handles references to the existing root only. Other paths and
OPEN_TREE_CLONE are unsupported. The allocator still requires a free
RAM inode and descriptor. Mount creation, detached mount trees, changes
of mount namespace and complete O_PATH coverage remain outside this
profile.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_open_tree.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/open-tree
python3 -I -S -B tests/check_disk_init_directory_stack.py build/open-tree/guest.elf
~~~

The [tests](../tests/test_disk_init_open_tree.py) compare root
descriptors with Linux in a private directory. They check the supported
flag combinations, the empty path, invalid descriptors, directory
metadata and EBADF results. No Linux mount or namespace is created.
The PC and Q35 workload duplicates and closes a descriptor, then
checks that a subsequently opened ordinary directory is seekable.
