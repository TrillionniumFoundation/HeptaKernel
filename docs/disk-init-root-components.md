# Metadata for dot components at the RAM root

The optional root_components profile recognizes paths composed only of
separators, dot and dot-dot components, with at least one dot component.
The RAM namespace has a single working directory at the root. A parent
step there remains at the root. A relative *at query uses AT_FDCWD or
a live directory descriptor. An absolute path ignores the descriptor.

The [HIA scanner](../src/disk_init_root_components.inc.hepta) checks the
user page bound on each step and rejects components longer than two
dots. A path containing another component follows the preceding lookup
route. stat, lstat, newfstatat and statx reuse the root descriptor record.
Empty names and the plain slash retain their earlier handling. This
does not resolve a dot prefix on a regular file or add nested directories.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_root_components.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/root-components
python3 -I -S -B tests/check_disk_init_directory_stack.py build/root-components/guest.elf
~~~

The [test](../tests/test_disk_init_root_components.py) reads Linux root
metadata with raw syscalls in an isolated child and checks each record
against stat of the Linux root. The RAM records are compared byte for
byte with their corresponding fstat and statx records. Hosted tests cover
a full page path, input and output sharing a buffer, unaligned writes
and output range failures. Both boot guests exercise all four calls.
