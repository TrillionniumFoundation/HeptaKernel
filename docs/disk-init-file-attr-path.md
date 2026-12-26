# File attributes by pathname

The [pathname provider](../src/disk_init_file_attr_path.inc.hepta)
extends [descriptor file attributes](disk-init-file-attr.md) to
regular names in the RAM namespace. The same inode byte is used for
file_getattr (468) and file_setattr (469) through a path, an existing
descriptor or a hard link. Renaming a file preserves its flags.
A relative path under a regular descriptor returns ENOTDIR. An
absolute path starts at the RAM root. Directories remain unsupported.

Object 105 gains a second import, hardlink_lookup. Its signature
is checked against the process provider before compilation. Earlier
objects retain their hashes. The ABI verifier accepts this second
import only when explicitly selected. The default kernel and full
Linux acceptance are unchanged.

See the Linux [file attribute interface](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/file_attr.c)
and the [RAM lookup provider](../src/disk_init_hardlinks.inc.hepta).

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_file_attr_path.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/file_attr_path
~~~

The [campaign](../tests/test_disk_init_file_attr_path.py) checks
all positions for a terminated five-byte regular name. An isolated
Linux child makes 675 comparisons in a temporary directory on a
filesystem supporting NOATIME and NODUMP. PC and Q35 each check
18 calls, including rename and hard links, and repeat the saved
observations.
