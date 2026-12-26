# Descriptor-relative extended attributes

The [xattrat profile](../src/disk_init_xattrat.inc.hepta) adds
x86-64 setxattrat (463), getxattrat (464), listxattrat (465) and
removexattrat (466) on top of the [xattr profile](disk-init-xattr.md).
All four call the same inode, permission and attribute code as their
pathname and descriptor counterparts.

AT_FDCWD and absolute names resolve in the existing single-component
namespace. AT_EMPTY_PATH allows a null pointer or empty string to
address an open regular file. Nonempty relative paths with a regular
file descriptor return ENOTDIR. AT_SYMLINK_NOFOLLOW is accepted in
this namespace with no symlinks. Any other flag bit returns EINVAL.

Set and get read a 16-byte argument made of a 64-bit value pointer,
32-bit value length and 32-bit flags. The sixth syscall argument
supplies the record size. As in
[Linux fs/xattr.c](https://github.com/torvalds/linux/blob/v6.18/fs/xattr.c),
undersized records return EINVAL. Sizes over one page and nonzero
extension bytes return E2BIG. Get requires zero flags. The record and
payload may be unaligned and are validated independently.

The existing two records per regular inode remain unchanged. Directory
attributes, ACLs, security labels and persistent backing are outside
this profile. The default boot and Linux acceptance status are unchanged.

## Verification

~~~sh
python3 -I -S -B tests/test_disk_init_xattrat.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/xattrat
~~~

The [campaign](../tests/test_disk_init_xattrat.py) checks all four
calls in native frames and against a Linux host with xattrat support.
The PC and Q35 programs carry calls through all six argument registers.
They exercise extended arguments, empty-path file access after unlink
and a legacy fgetxattr read, followed by a saved whole-page replay.
