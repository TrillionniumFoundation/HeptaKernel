# Unprivileged fanotify groups

The optional fanotify_init profile adds x86-64 syscall 300 for notification
groups reporting file identifiers. The [HIA source](../src/disk_init_fanotify_init.inc.hepta)
validates group and event flags before allocation. The group owns one RAM
storage slot and retains both words in the first sixteen bytes. Duplicated
descriptors share the open file description. FAN_CLOEXEC applies to the new
descriptor and FAN_NONBLOCK controls reads from the group.

This step covers group creation and the idle state. FIONREAD reports zero,
poll reports no readiness and a nonblocking read returns EAGAIN. A blocking
read or vectored read returns EOPNOTSUPP. Marks and notification delivery
remain outside this profile, as do privileged classes and mount reports.
A valid mount-only request returns EOPNOTSUPP. The RAM graph can return
ENOSPC when both slots are occupied.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_fanotify_init.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/fanotify-init
python3 -I -S -B tests/check_disk_init_directory_stack.py build/fanotify-init/guest.elf
~~~

The [test](../tests/test_disk_init_fanotify_init.py) compares raw system
calls on a Linux host supporting unprivileged fanotify without CAP_SYS_ADMIN.
It checks flag combinations, saved state, descriptor and status flags,
FIONREAD, poll, seek, read and write errors. It closes each empty group
without registering a watch. The PC and Q35 guests also exercise duplication,
last close, slot reuse and replay.
