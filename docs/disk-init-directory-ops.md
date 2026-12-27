# Directory operations provider

The optional directory_ops build splits the getdents profile into seven
HIA translation units. The original six-unit build and earlier profiles
remain available. This split adds no syscalls. The directory and data
limits documented in [getdents](disk-init-getdents.md) still apply.

The [builder](../tools/build_disk_init_directory_ops.py) retains the
bytes for units 075, 102, 103, 105 and 106. It moves the enumeration
handlers from 104 to 107-directory-ops.o. Unit 104 calls directory_route
once from process_route and once from process_dispatch. It calls
directory_dispatch only for a selected syscall. Both read/write buffer
arguments and the two scalar arguments fit in the six integer argument
registers of the native calling convention. Unit 107 imports file_fd from
102 for descriptor validation. Its copies of process_file_inode,
uc_frame_read_frame and uc_frame_write_word keep their exact HIA bodies.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_directory_ops.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/directory-ops
python3 -I -S -B tests/check_disk_init_directory_stack.py build/directory-ops/guest.elf
~~~

The [checks](../tests/test_disk_init_directory_ops.py) compare all
definitions before and after the split, reject altered inputs, verify
ELF ABI records and relocation targets, and compare scans of a changing
namespace with Linux. The PC and Q35 workload creates, renames and
removes a directory between scans on an open description. The stack
check measures the linked standalone syscall path. The complete boot
image still requires its own stack verification.
