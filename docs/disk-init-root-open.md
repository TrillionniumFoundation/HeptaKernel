# Directory descriptors for the namespace root

The [root_open profile](../src/disk_init_root_open.inc.hepta) handles
read-only O_DIRECTORY requests for / or the current directory (.).
Both open and openat accept absolute paths. Relative paths require
AT_FDCWD for openat. O_NONBLOCK, O_CLOEXEC and O_LARGEFILE are
supported together. Other requests keep their previous routing.

A root descriptor uses one of the two available anonymous inode slots.
The public fstat result uses root inode 11, mode 0755 and size 96,
consistent with the directory hierarchy. The older standalone frame
bridge still supplies its original inode for separate pathname calls.
SEEK_SET and SEEK_CUR share the file position across duplicate descriptors.
Scalar reads return EISDIR. Scalar writes return EBADF. This profile
does not enumerate entries, open named subdirectories, implement
openat2 on the root or change the working directory. Full Linux
acceptance remains on hold.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_root_open.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/root_open
python3 -I -S -B tests/check_disk_init_event_stack.py build/root_open/guest.elf
~~~

The [campaign](../tests/test_disk_init_root_open.py) compares both
open calls, access flags, scalar reads and writes, status and seeks
against a private Linux directory. Linux identity and size come from
a separate stat on that directory. Both boards exercise a shared
offset and reopening the root after its last alias closes.
