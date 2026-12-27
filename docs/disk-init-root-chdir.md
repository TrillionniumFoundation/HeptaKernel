# Working directory at the namespace root

The optional root_chdir profile handles chdir and fchdir in the
[HIA directory provider](../src/disk_init_root_chdir.inc.hepta).
The current directory is the namespace root. Paths made up of slash,
dot and dot-dot components resolve there. An open root descriptor or
one of its duplicates can also select the root. The file offset and
descriptor flags survive the operation.

For a final regular component, the handler looks up the current file
and directory tables. A missing entry returns ENOENT and a regular
file returns ENOTDIR. An invalid descriptor returns EBADF. Components
are limited to 31 bytes and the pathname must fit the mapped page.
Entering a live subdirectory or following a non-root intermediate
component returns EOPNOTSUPP. This profile leaves the root-only getcwd
implementation intact. It does not support a mutable working directory
below the root or change full Linux acceptance.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_root_chdir.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/root-chdir
python3 -I -S -B tests/check_disk_init_directory_stack.py build/root-chdir/guest.elf
~~~

The [tests](../tests/test_disk_init_root_chdir.py) run raw Linux
syscalls in a child. They switch from a temporary directory to the real
root by descriptor and check the resulting path. The guest checks
include an unlinked name, a duplicated root descriptor and the shared
seek position before and after fchdir.
