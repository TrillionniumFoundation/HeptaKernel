# Root directory opens with openat2

The optional root_openat2 profile opens the single RAM root through
x86-64 syscall 437. The [HIA extension](../src/disk_init_root_openat2.inc.hepta)
validates the open_how span and checks any extension bytes before routing
read-only and O_PATH requests to the existing directory allocator. Other
paths keep the earlier openat2 implementation.

The root path can contain dot and parent components. Supported resolve
flags are NO_XDEV, NO_MAGICLINKS and NO_SYMLINKS on this path. Ordinary
opens retain O_DIRECTORY and O_NONBLOCK when requested. Path references
retain O_DIRECTORY and O_NOFOLLOW. Both support O_CLOEXEC. The group of
two RAM file slots also stores directory handles. A valid root request
can therefore fail with ENOSPC while the slots are occupied.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_root_openat2.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/root-openat2
python3 -I -S -B tests/check_disk_init_directory_stack.py build/root-openat2/guest.elf
~~~

The [test](../tests/test_disk_init_root_openat2.py) compares opened root
identities, flags and invalid requests to Linux. It checks both RAM slots,
the last valid open_how spans and nonzero extension bytes. The PC and Q35
guests exercise a second lookup through a live directory descriptor and
verify path-only and read-only behavior. The cumulative test keeps the old
unsupported-dot expectation for earlier profiles.
