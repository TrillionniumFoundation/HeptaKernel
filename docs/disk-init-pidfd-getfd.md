# Duplicate a descriptor from the running task

[pidfd_getfd](../src/disk_init_pidfd_getfd.inc.hepta) accepts a live
process or thread descriptor from pidfd_open and a target descriptor
in the same task. It installs the target in the lowest available slot,
sets FD_CLOEXEC, copies the access rights and increments the reference
count on the shared open file description. The new slot has its own
generation. The file position remains shared after the original closes.

Nonzero flags return EINVAL. A missing target or invalid process
descriptor returns EBADF. The eight-slot descriptor limit returns
EMFILE. A generation that cannot advance returns EOVERFLOW. These
errors leave the descriptor graph intact. Cross-process descriptor
transfer is outside the one-task profile. Full Linux acceptance
remains on hold.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_pidfd_getfd.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/pidfd_getfd
python3 -I -S -B tests/check_disk_init_event_stack.py build/pidfd_getfd/guest.elf
~~~

The [tests](../tests/test_disk_init_pidfd_getfd.py) compare Linux
aliases of an unlinked queue and a pidfd opened by the test itself.
They check flags, access, readiness, shared offsets and duplication
through aliases. The hosted campaign also checks table exhaustion,
generation overflow and inconsistent reference counts. PC and Q35
exercise slot reuse and a final read after the original queue and
the process descriptor have both closed.
