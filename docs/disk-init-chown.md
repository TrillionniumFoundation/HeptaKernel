# Ownership checks for RAM files and directories

The [ownership provider](../src/disk_init_chown.inc.hepta) adds
chown (92), fchown (93), lchown (94) and fchownat (260) to
[identity controls](disk-init-identity-controls.md). The single
task owns the files and directories in this namespace, has their
primary group, and has neither CAP_CHOWN nor supplementary groups.
An owner or group input of 0xffffffff preserves the current ID.
The only admitted explicit ID is the current value zero. A request
for a different owner or group returns EPERM after target resolution.

The provider accepts AT_SYMLINK_NOFOLLOW and AT_EMPTY_PATH. The
existing namespace has no symlinks. The empty string with
AT_EMPTY_PATH names the current directory or an open file. A null
pointer faults. Names and file descriptors use the retained
[hard link](disk-init-hardlinks.md) and open-file lookup routines.
The [composer](../tools/build_disk_init_chown.py) pins the directory
sentinel returned by the hard link lookup. Both names of a linked
inode and a descriptor surviving the last unlink resolve consistently.

The profile retains its single-component path limit, fixed timestamps
for ctime and restricted regular-file modes without set-ID bits.
It has no privileged ownership transfer or ID translation across
mounts. Default images and full Linux acceptance remain unchanged.

The reference paths are the pinned Linux
[chown entries](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/open.c)
and [ownership checks](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/attr.c).

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_chown.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/chown
~~~

The [campaign](../tests/test_disk_init_chown.py) checks full frame,
page and task memory. An unprivileged Linux child compares all four
calls on temporary objects, mapping the current IDs to the child's
own IDs. PC and Q35 compare 29 returns and the entire page, including
stat data before and after unlink, then replay the observations.
