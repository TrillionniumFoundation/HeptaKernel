# File watches and inotify delivery

This profile adds x86-64 `inotify_add_watch` (254) and
`inotify_rm_watch` (255). Each queue can watch the other
anonymous-inode slot when it holds a live regular file. The
implementation compares up to 32 filename bytes in the current
flat namespace. A watch records the file identity, inode
generation, interest bits and a positive watch descriptor.
A repeated add replaces the interests. `IN_MASK_ADD` merges
them and `IN_MASK_CREATE` rejects an existing watch.

The [HIA frame hook](../src/disk_init_inotify_watch.inc.hepta)
passes ordinary calls through the original dispatcher. A
successful open or a positive read or write delivers the
corresponding `IN_OPEN`, `IN_ACCESS` or `IN_MODIFY` event
for the watched inode. It checks the generation before the
operation and tracks the committed generation afterward. This
handles write-induced version increments without attributing
activity on a recycled slot to an old watch.

Consecutive identical records are coalesced. Explicit removal
appends `IN_IGNORED`. The final queue slot is reserved for
`IN_Q_OVERFLOW` with watch descriptor -1. There is no
directory monitoring, path traversal, automatic delete
notification, global watch quota or blocking wait. File data
operations outside syscall numbers 0, 1 and 17 through 20 are
outside the access and modify hook. Open handling covers 2,
85, 257 and 437. Full Linux acceptance remains on hold.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_inotify_watch.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/inotify_watch
python3 -I -S -B tests/check_disk_init_event_stack.py build/inotify_watch/guest.elf
~~~

The [campaign](../tests/test_disk_init_inotify_watch.py)
compares actual watch registration, activity, readiness, dequeue
and removal with Linux in an isolated temporary directory. The
hosted checks also cover stale generations, re-registration and
queue saturation. The regular VFS calls run twice with identical
input and a disabled watch on the first run, so the test can check
the exact state changes due to event delivery. PC and Q35 compare
the complete user page and replay the observed state.
