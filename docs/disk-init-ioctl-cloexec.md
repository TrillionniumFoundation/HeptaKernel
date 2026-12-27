# Descriptor close-on-exec ioctls

The [ioctl_cloexec profile](../src/disk_init_ioctl_cloexec.inc.hepta)
recognizes FIOCLEX and FIONCLEX on the x86-64 ioctl syscall. A successful
operation changes the selected descriptor's close-on-exec flag. It
preserves flags on aliases and file status on the shared open file
description. Neither command accesses its third argument.

For ioctl, the metadata provider uses the low 32 bits of RSI as the
command when delegating to the process provider. Calls such as prctl
retain their RDI selection. The descriptor lookup validates the file
graph before the write and propagates EBADF and graph errors. FIONBIO
and FIONREAD keep their existing routes. The seven-unit ABI and old
profile outputs are unchanged.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_ioctl_cloexec.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/ioctl-cloexec
python3 -I -S -B tests/check_disk_init_directory_stack.py build/ioctl-cloexec/guest.elf
~~~

The [tests](../tests/test_disk_init_ioctl_cloexec.py) compare raw
Linux ioctls and F_GETFD results on eventfd aliases, pipes and local
socket pairs. The guest checks regular files and event descriptors,
including duplication, close and F_GETFL after clearing the flag.
The existing eight-descriptor table limit and full Linux hold remain.
