# Inotify queue descriptors

The [HIA provider](../src/disk_init_inotify_init.inc.hepta)
adds `inotify_init` (253) and `inotify_init1` (294). It checks
the low 32 bits of the flags, reserves a zeroed anonymous object
through the existing event allocator, and sets read-only rights
on the descriptor and its open file description. `IN_CLOEXEC`
is descriptor-local. Duplicates share `IN_NONBLOCK` and pending
records. Final close retires the anonymous object.

The first 64 bytes of the inode page are reserved for watch state.
The rest holds up to 252 nameless 16-byte events. Scalar reads
consume whole records and compact the unread prefix. Poll, select
and `FIONREAD` inspect the same byte count. A short buffer returns
`EINVAL` when a record is pending. This bounded implementation
preflights the full output span and preserves the queue on faults.
Reads requiring sleep or vectored delivery are unsupported.

This profile covers the descriptor and queue consumer. Its guest
does not install watches. The Linux child generates real
`IN_IGNORED` events through repeated add/remove operations.
The hosted test seeds the HIA queue with independently packed
records for the same watch numbers and compares polling, available
bytes, ordered reads and short-buffer errors. Watch registration,
filesystem event production and named directory records require
additional profiles.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_inotify_init.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/inotify_init
python3 -I -S -B tests/check_disk_init_event_stack.py build/inotify_init/guest.elf
~~~

The [campaign](../tests/test_disk_init_inotify_init.py)
checks 1,727 hosted frames and 133 Linux comparisons. PC and Q35
cover 17 returns each and all user bytes on replay.
Full Linux acceptance remains on hold.
