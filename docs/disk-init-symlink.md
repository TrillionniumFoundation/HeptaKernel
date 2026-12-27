# Creating and reading symbolic links in the RAM namespace

The optional symlink profile implements symlink and symlinkat in the
[HIA directory provider](../src/disk_init_symlink.inc.hepta). A link
takes a free inode in the same two-slot store as ordinary files.
It keeps the target bytes, length, generation and mode S_IFLNK|0777.
Targets may name missing files. The handler copies the literal target
without resolving it. The occupied name and inode survive a rename.
Unlink releases the name, and allocation checks the existing open-file
and queue reservations before reusing storage.

A new name is a single root component of 1 to 31 bytes, optionally
preceded by a slash. Relative names accept AT_FDCWD or a live root
descriptor. The target including the terminating NUL must fit in the
mapped user page. The handler rejects empty targets. An existing name
returns EEXIST and a full store returns ENOSPC. readlink and readlinkat
copy at most the requested number of bytes and leave the following byte
alone. Both directory record formats report DT_LNK.

The [builder](../tools/build_disk_init_symlink.py) reuses the file
provider's validation and reset routines in the directory unit. The
seven providers keep their previous external calls. The other units
allow the new mode in the inode table. This profile covers creation,
reading the link itself and namespace operations. General traversal
through symbolic links in open, stat and other pathname operations,
nested directories and persistent storage remain outside its scope.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_symlink.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/symlink
python3 -I -S -B tests/check_disk_init_directory_stack.py build/symlink/guest.elf
~~~

The [tests](../tests/test_disk_init_symlink.py) compare syscall results,
complete user pages and inode state. A separate Linux child creates links
in a temporary directory and checks modes, lengths, link counts, target
bytes, descriptor-relative operations and both getdents formats. The
directory comparison uses lstat so it also checks dangling links. PC
and Q35 exercise full storage, replacement after unlink, duplicate
names, truncated readback, directory scans, rename and cleanup.
