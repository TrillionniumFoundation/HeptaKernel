# Directory mutations through a RAM root descriptor

The optional root_mutations profile resolves mkdirat, unlinkat,
fchmodat and fchmodat2 against an open RAM root directory. Both regular
directory handles and O_PATH references retain this behavior when
duplicated. The [HIA selector](../src/disk_init_root_mutations.inc.hepta)
uses the [root descriptor lookup](disk-init-root-lookup.md) for relative
names. The single-root namespace still has two file storage slots and
eight directory records. A root handle occupies one file storage slot.

The existing permission, umask and removal logic handles the resulting
name. AT_REMOVEDIR distinguishes directory removal from file unlink.
The change does not implement nested trees, mounts or arbitrary
subdirectory descriptors.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_root_mutations.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/root-mutations
python3 -I -S -B tests/check_disk_init_directory_stack.py build/root-mutations/guest.elf
~~~

The [test](../tests/test_disk_init_root_mutations.py) switches the
Linux child to another working directory before the relative calls.
It compares raw syscall results, checks each changed object's mode
and verifies removal through the retained descriptor. Hosted checks
cover both file slots and names up to 31 bytes including their last
legal position on the user page. PC and Q35 also read metadata before
and after mode changes and use a duplicate after close.
