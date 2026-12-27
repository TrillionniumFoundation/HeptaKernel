# Process links for anonymous descriptors

The [anon_links profile](../src/disk_init_anon_links.inc.hepta)
extends [proc_links](disk-init-proc-links.md) to event counters,
epoll, timerfd, signalfd, inotify and pidfd. Both readlink variants
identify the live descriptor through the file graph. An open alias
continues to work after the original descriptor closes.

| Descriptor | Returned bytes |
| --- | --- |
| eventfd or eventfd semaphore | anon_inode:[eventfd] |
| epoll | anon_inode:[eventpoll] |
| timerfd | anon_inode:[timerfd] |
| signalfd | anon_inode:[signalfd] |
| inotify | anon_inode:inotify |
| pidfd or thread pidfd | anon_inode:[pidfd] |

The HIA emitter stores the strings in three little-endian words and
copies the requested prefix without a terminator. The inotify marker
uses the same validator as the readiness provider, including when
events are pending. Sockets, pipes, memfd and message queues still
lack process link targets in this profile. The descriptor and path
limits from proc_links remain in effect.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_anon_links.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/anon-links
python3 -I -S -B tests/check_disk_init_directory_stack.py build/anon-links/guest.elf
~~~

The [tests](../tests/test_disk_init_anon_links.py) open all six
descriptor classes and compare raw Linux process links, truncation and
output guards. The PC and Q35 program recycles descriptor numbers,
duplicates each descriptor, closes its original and reads through the
surviving alias. Full Linux acceptance remains on hold.
