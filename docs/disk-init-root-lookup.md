# Relative file lookup through a RAM root descriptor

The optional root_lookup profile accepts the descriptor of an open
RAM root as the base for openat, openat2, newfstatat, statx, faccessat
and faccessat2. This applies to directory handles and O_PATH references,
including duplicates and references returned by open_tree.

The [HIA implementation](../src/disk_init_root_lookup.inc.hepta) walks
the existing file description and verifies its root tag. The current
directory in this profile is always the RAM root. While dispatching a
nonempty relative name against that same directory, the caller can reuse
the AT_FDCWD path. The original directory descriptor, including its high
bits, is restored to the outgoing register frame and task snapshot on
both success and error. Internal scratch records contain the normalized
request. Absolute names, empty names and unrelated descriptors retain
their previous behavior.

The existing namespace and path rules still apply. This does not add
subdirectory traversal or arbitrary O_PATH opens.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_root_lookup.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/root-lookup
python3 -I -S -B tests/check_disk_init_directory_stack.py build/root-lookup/guest.elf
~~~

The [test](../tests/test_disk_init_root_lookup.py) opens each kind of
directory descriptor, changes the Linux working directory before the
relative call, and checks the opened inode, metadata or error against
the retained directory. Hosted checks cover both RAM slots, missing
names and the last valid byte of the input page. PC and Q35 exercise
all six calls, a duplicated reference after close, a regular file used
as a directory and an AT_EMPTY_PATH query.
