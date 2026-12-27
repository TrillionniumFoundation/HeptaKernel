# Process descriptors for the running task

[pidfd_open](../src/disk_init_pidfd_open.inc.hepta) creates a process
or thread descriptor for the single running task. PIDFD_THREAD and
PIDFD_NONBLOCK can be combined. The descriptor is close-on-exec and
supports the existing dup, fcntl and close operations. Poll stays
quiet while the process lives. The offset is not seekable.

The existing pidfd_send_signal and process_madvise paths now resolve
a live process descriptor as well as their special self targets.
PIDFD_THREAD changes the default signal scope. An explicit thread
or thread-group selection takes precedence. The blocked self-signal
model and the mapped page limits still apply.

Each open uses one of two free anonymous inode slots. Another PID
is outside the single-task namespace. This profile does not cover
task exit notification, waiting on another process, pidfd metadata
queries or fetching descriptors from a different process. Full Linux
acceptance remains on hold.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_pidfd_open.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/pidfd_open
python3 -I -S -B tests/check_disk_init_event_stack.py build/pidfd_open/guest.elf
~~~

The [test](../tests/test_disk_init_pidfd_open.py) compares descriptor
flags, poll, I/O rejection, signal origin and memory advice with Linux.
The Linux child opens only its own live process and blocks both test
signals before sending them. A private page verifies MADV_DONTNEED.
The PC and Q35 workloads close the original descriptor, use an alias,
then close that alias and reuse the released inode slot.
