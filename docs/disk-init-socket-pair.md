# Anonymous UNIX stream socket pairs

The [event provider](../src/disk_init_socket_pair.inc.hepta)
adds x86-64 `socketpair` (53) for AF_UNIX SOCK_STREAM with
protocol zero or AF_UNIX, SOCK_NONBLOCK and SOCK_CLOEXEC.

A reservation checks both descriptor and open file description
slots and their generation counters before publishing the pair.
Both ends support reads and writes. Duplicates retain the same
endpoint through their shared open file description. Each pair
occupies one anonymous inode slot. Its data page holds the two
queue lengths and two independent 2016-byte receive queues.

Scalar and vectored I/O support short transfers. A nonblocking
read on an empty live stream returns EAGAIN. After the last peer
descriptor closes, remaining bytes can be drained before EOF.
FIONREAD and the readiness path see the endpoint's receive queue.
The per-descriptor close-on-exec bit and shared nonblocking status
remain visible to fcntl.

The profile returns EOPNOTSUPP for unsupported socket kinds or
protocols, operations that would have to sleep and writes that
would need SIGPIPE delivery. The bounded model does not implement
the Linux send buffer size, pathname sockets, ancillary data or
network protocols. Socket-specific stat metadata and address
queries are outside this profile. The backing inode still has
the internal mode assigned by the anonymous pipe reservation.
Failed allocations leave the guest descriptor output untouched.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_socket_pair.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/socket_pair
python3 -I -S -B tests/check_disk_init_event_stack.py build/socket_pair/guest.elf
~~~

The [campaign](../tests/test_disk_init_socket_pair.py) checks all
4097 output offsets, generation overflow, inode exhaustion and
queue capacity. A Linux child checks both endpoints against real
socket pairs, including interleaved scalar and vectored transfers,
poll and FIONREAD. PC and Q35 exercise duplication, peer closure,
drain, EOF and reuse with replay of the saved guest state.
Full Linux acceptance remains on hold.
