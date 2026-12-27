# Changing link targets through RAM pathnames

The optional link_mutations profile adds final-link handling for
chmod, fchmodat, fchmodat2 and truncate to the
[link resolver](disk-init-link-follow.md). A permission change updates
the resolved regular inode. A length change checks permission and the
existing pin, size and generation limits on that same inode. Shrinking
clears removed bytes and growth zeroes the new range. Neither operation
alters the link's text or mode.

The [HIA selection code](../src/disk_init_link_mutations.inc.hepta)
preserves EINVAL for a negative length and invalid fchmodat2 flags.
When fchmodat2 requests AT_SYMLINK_NOFOLLOW on a link, it sends the
resolver an unsupported option above the 32-bit userspace flag range.
This returns EOPNOTSUPP before the target is read. Cycles and dangling
links otherwise return ELOOP and ENOENT. The same single-task,
single-component and two-inode limits apply.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_link_mutations.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/link-mutations
python3 -I -S -B tests/check_disk_init_directory_stack.py build/link-mutations/guest.elf
~~~

The [tests](../tests/test_disk_init_link_mutations.py) retain an open
Linux descriptor to the regular target. They check its mode, size and
contents after operations on the link. Hosted checks cover every
ordinary permission combination in both slots. The PC and Q35 workload
compares a change through a link with a direct query of the target,
checks the link itself and repeats the operations after removing the
target and forming a cycle.
