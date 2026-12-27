# Sharing inode validation across HIA providers

The optional inode_checks profile uses the existing file_rename_ready
export from the file provider. Unit 105 imports it for unshare and ustat.
Unit 107 imports it for symbolic link allocation. The
[declaration](../src/disk_init_inode_checks.inc.hepta) takes one
mutable buffer and returns a boolean. Its effects permit reads and
traps. The file provider retains its existing ABI and object bytes.

The [builder](../tools/build_disk_init_inode_checks.py) checks every
transitive validator dependency against the file provider. Four local
helper names in the accounting unit are normalized for comparison.
The builder keeps local definitions still reachable from other calls.
It removes nine definitions from accounting and seven from directory
operations. Five of the seven usercopy and provider objects keep their
previous digests. The pinned standalone build saves 21,497 bytes in the
two linked text sections before alignment.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_inode_checks.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/inode-checks
python3 -I -S -B tests/check_disk_init_directory_stack.py build/inode-checks/guest.elf
~~~

The [tests](../tests/test_disk_init_inode_checks.py) reject changed
validator bodies and require the three new calls to resolve to the
existing file export. Earlier profiles keep their original import
checks. A Linux child checks symlink creation, unshare on private
resources and target readback. The hosted tests corrupt descriptors,
pin fields and inode modes and require EIO on all three validation
paths. PC and Q35 also check capacity before and after allocation.

This change preserves the limits of the [symlink profile](disk-init-symlink.md).
The complete boot build needs its own linked stack and layout checks.
