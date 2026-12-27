# Read-only opens of the RAM root

The optional root_readonly profile resolves read-only open and openat
calls on the RAM root, including paths made of dot and parent components.
O_DIRECTORY remains optional. The [HIA change](../src/disk_init_root_readonly.inc.hepta)
reuses the existing directory allocation and metadata logic. The status
flags reported through F_GETFL include O_DIRECTORY only when requested,
and the normal directory read and seek behavior still applies.

The same RAM graph supports O_PATH references. A handle consumes one of
the two file storage slots, so allocation can return ENOSPC. This profile
does not open arbitrary subdirectories or make a directory writable.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_root_readonly.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/root-readonly
python3 -I -S -B tests/check_disk_init_directory_stack.py build/root-readonly/guest.elf
~~~

The [test](../tests/test_disk_init_root_readonly.py) compares open,
openat, seek and descriptor flags with Linux on the root directory.
Hosted checks verify the file graph, full root record and page-sized
path. Both boot guests exercise read rejection, duplication, close and
a second relative lookup through a retained descriptor.
