# Extended attributes on RAM files

The opt-in [xattr provider](../src/disk_init_xattr.inc.hepta) adds
twelve x86-64 calls to the [explicit timestamp profile](disk-init-utimes.md).
The pathname variants resolve the same regular files because this
namespace contains no symbolic links.

| Numbers | Path | No follow | Open descriptor |
| --- | --- | --- | --- |
| 188–190 | setxattr | lsetxattr | fsetxattr |
| 191–193 | getxattr | lgetxattr | fgetxattr |
| 194–196 | listxattr | llistxattr | flistxattr |
| 197–199 | removexattr | lremovexattr | fremovexattr |

Names must begin with `user.` followed by a nonempty suffix, and
the full name fits 255 bytes. Values can be empty and can include
zero bytes. The code checks owner read permission for get and write
permission for set and remove. It follows the
[Linux extended attribute interface](https://github.com/torvalds/linux/blob/v6.18/fs/xattr.c)
for XATTR_CREATE, XATTR_REPLACE, zero-size output queries, ERANGE
on short buffers and ENODATA on absent keys. Lists contain consecutive
NUL-terminated names in slot order. The entire output must fit within
the guest page before the first byte is copied.

## Bounds

Each of the two regular inodes owns two 352-byte records in
[119696, 121104) of the task context. Each record contains two 64-bit
lengths, a 256-byte name and an 80-byte value. Replacing a value or
removing a name clears the previous payload. Hard links and open
descriptors share the records, including after the last unlink.
Inode allocation clears both records before reuse.

A third key or a valid value exceeding 80 bytes returns ENOSPC.
The Linux 65536-byte limit is checked separately and oversized values
return E2BIG. The other namespaces, security modules, ACLs, directories,
change times and persistent storage remain outside this profile. The
default image and the full Linux acceptance decision are unchanged.

## Verification

~~~sh
python3 -I -S -B tests/test_disk_init_xattr.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/xattr
~~~

The [campaign](../tests/test_disk_init_xattr.py) checks lengths at
the page boundary, binary payloads, duplicate keys, aliasing, invalid
pointers, malformed records and access modes with full frame and
context comparisons. The independent Linux child uses a temporary
regular file on a filesystem with user extended attributes. PC and
Q35 both exercise descriptor access, alias mutation, unlink retention,
and subsequent inode reuse, with saved whole-page replay.
