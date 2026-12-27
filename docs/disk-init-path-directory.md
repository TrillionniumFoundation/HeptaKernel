# Root O_PATH references through open and openat

The optional path_directory profile accepts O_PATH on the two root
spellings, dot and slash. openat accepts a dot relative to AT_FDCWD
or an existing root descriptor. Absolute root lookup ignores the
directory descriptor. An invalid relative descriptor returns EBADF.

The [HIA change](../src/disk_init_path_directory.inc.hepta) stores the
O_PATH, O_DIRECTORY and O_NOFOLLOW bits for F_GETFL. O_CLOEXEC is kept
in the descriptor table. Other file status flags such as O_NONBLOCK do
not affect the path reference. The [open_tree guard](disk-init-open-tree.md)
also covers these descriptors after duplication and rejects ordinary I/O.
An independently opened directory keeps its own position and read access.

The storage, flag and namespace limitations of open_tree still apply.
This profile does not add O_PATH for arbitrary names or mount operations.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_path_directory.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/path-directory
python3 -I -S -B tests/check_disk_init_directory_stack.py build/path-directory/guest.elf
~~~

The [tests](../tests/test_disk_init_path_directory.py) compare both
syscalls with Linux using a private directory. The checks cover status
and descriptor flags, metadata, fchdir, invalid seek and read operations
and opening a second reference relative to the first. The PC and Q35
workload also exercises duplication, close and reuse of the storage.
