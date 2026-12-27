# Relative extended attributes through the RAM root

The optional root_xattr profile resolves setxattrat, getxattrat,
listxattrat and removexattrat for an existing file relative to an open
root directory descriptor. The [HIA selector](../src/disk_init_root_xattr.inc.hepta)
recognizes x86-64 calls 463 through 466. It uses the same root graph
validation as [relative lookup](disk-init-root-lookup.md). The earlier
empty-path and absolute-name handling stays in place.

The current namespace still uses two file slots with two extended
attribute records per inode. Tests exercise one user attribute and
binary values from zero to 80 bytes. This change does not add a
persistent extended attribute store or security label management.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_root_xattr.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/root-xattr
python3 -I -S -B tests/check_disk_init_directory_stack.py build/root-xattr/guest.elf
~~~

The [test](../tests/test_disk_init_root_xattr.py) changes the Linux
working directory before calling all four operations through a retained
directory descriptor. It compares raw return values and protected
buffers for creation, replacement, missing attributes, size queries,
short buffers and removal. Hosted tests check both inode slots. PC
and Q35 duplicate an O_PATH reference and repeat queries after closing
the first descriptor.
