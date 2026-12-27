# UNIX stream message batches

The [event provider](../src/disk_init_socket_batch.inc.hepta)
adds sendmmsg (307) and recvmmsg (299) on the existing anonymous
UNIX stream pairs. Each 64-byte x86-64 mmsghdr contains a normal
message header and a 32-bit output count at offset 56. Only
completed entries contribute to the syscall result. A short
send ends a batch. An inaccessible output count can follow a
committed byte transfer.

MSG_WAITFORONE switches remaining receives to nonblocking
operation after one success. A later EAGAIN leaves the previous
results visible. Another late receive error is saved per endpoint,
advertised via POLLERR and consumed by the next recvmmsg or
getsockopt(SO_ERROR). Both options and ordinary data still share
the original queue storage.

The receive profile requires a null timeout. Timed waits,
ancillary data, sleeping, network endpoints and full socket error
handling outside these batch operations remain out of scope.
Each header, vector and payload must fit in the user page.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_socket_batch.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/socket_batch
python3 -I -S -B tests/check_disk_init_event_stack.py build/socket_batch/guest.elf
~~~

The [campaign](../tests/test_disk_init_socket_batch.py) checks
page boundaries, short sends and output count faults. It compares
empty batches, repeated peeks, WAITFORONE, invalid iovecs, deferred
errors and the successful prefix of a batch against Linux.
Both boards exercise two messages, a partial receive, SO_ERROR
and a later drain, followed by replay of the saved result.
Full Linux acceptance remains on hold.
