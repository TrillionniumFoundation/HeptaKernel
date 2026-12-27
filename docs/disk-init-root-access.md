# Access checks on the RAM root

The optional root_access profile checks the owner's access to the
fixed 0755 RAM root. access, faccessat and faccessat2 share the
[dot component scanner](disk-init-root-components.md). The owner can
read, write and search this directory. Invalid mode bits or unsupported
faccessat2 flags return EINVAL.

The [HIA handler](../src/disk_init_root_access.inc.hepta) also checks
empty names through retained root handles. faccessat2 permits them with
AT_EMPTY_PATH. As on the Linux reference, a null pointer still returns
EFAULT for this operation. This change does not grant access to other
inodes or introduce additional credentials.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_root_access.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/root-access
python3 -I -S -B tests/check_disk_init_directory_stack.py build/root-access/guest.elf
~~~

The [test](../tests/test_disk_init_root_access.py) exercises the full
owner mode set through ordinary and O_PATH handles. The Linux child
compares raw calls in a private directory and its parent, both owned
by the caller. Hosted tests include a page-sized name. The PC and Q35
program uses a duplicated path descriptor after close. The cumulative
test selects the successful dot expectation only from this profile
onward. Earlier profiles retain the unsupported result.
