# UNIX stream half-close

The [event provider](../src/disk_init_socket_shutdown.inc.hepta)
adds x86-64 shutdown (48). A word at offset 16 of each anonymous
pair's data page stores one shutdown bit per receiving endpoint.
SHUT_RD sets the caller's bit, SHUT_WR sets the peer's bit and
SHUT_RDWR sets both. Repeating a request leaves the same state.
Every descriptor for an endpoint sees the same shutdown state.

Queued bytes remain readable before EOF. The reverse direction can
continue to transfer data during a half-close. The poll path sets
POLLIN, POLLRDNORM and POLLRDHUP on a closed receive direction
and reports POLLHUP on full shutdown even with no interest flags.
The existing profile refuses writes requiring SIGPIPE delivery
with EOPNOTSUPP. Blocking and network sockets remain out of scope.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_socket_shutdown.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/socket_shutdown
python3 -I -S -B tests/check_disk_init_event_stack.py build/socket_shutdown/guest.elf
~~~

The [campaign](../tests/test_disk_init_socket_shutdown.py) compares
all ordered pairs of shutdown modes and endpoint choices on both
inode slots with Linux. It covers invalid descriptors and modes,
buffered reads, EOF, the reverse stream, repeated shutdown and four
poll masks. PC and Q35 verify shutdown through a duplicate with
a complete output page and saved guest state replay.
Full Linux acceptance remains on hold.
