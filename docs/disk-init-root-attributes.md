# Relative file creation and timestamps

The optional root_attributes profile lets mknodat, fchownat, futimesat
and utimensat resolve a nonempty relative name through an open RAM root
directory. The [HIA selector](../src/disk_init_root_attributes.inc.hepta)
shares the directory graph check with [root lookup](disk-init-root-lookup.md).
The same base applies to ordinary directory handles, O_PATH references
and duplicate descriptors.

Existing operation limits still apply. mknodat creates a regular file
in a free RAM slot with the current umask. Ownership operations retain
the fixed task owner and group. Explicit microsecond and nanosecond
timestamps use the per-inode records and utimensat can preserve a field
with UTIME_OMIT. These checks do not cover a live wall clock, additional
user identities or device nodes.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_root_attributes.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/root-attributes
python3 -I -S -B tests/check_disk_init_directory_stack.py build/root-attributes/guest.elf
~~~

The [tests](../tests/test_disk_init_root_attributes.py) open the Linux
directory, switch to a different working directory and compare raw calls
through the retained handle. Owner checks use the corresponding effective
Linux identity. The cases include umask, duplicate creation, invalid
fractions and preservation of the previous timestamp on rejection.
Both guests inspect timestamps through newfstatat and statx, duplicate
a root descriptor and check errors after unlink.
