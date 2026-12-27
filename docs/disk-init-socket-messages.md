# Connected UNIX stream messages

The [event provider](../src/disk_init_socket_messages.inc.hepta)
adds x86-64 sendto (44) and recvfrom (45) on existing anonymous
AF_UNIX stream pairs. The calls share the same two queues with
read, write and their vectored forms.

MSG_DONTWAIT applies to a single transfer. MSG_PEEK reads without
removing bytes. A send after write shutdown with MSG_NOSIGNAL
returns EPIPE even for a zero-byte request. Other sends requiring
SIGPIPE delivery remain outside the profile. A nonempty destination
address on an already connected socket is checked for length and
accessibility before returning EISCONN.

Successful recvfrom calls that request a source address return
a zero address length for an unnamed sender. The kernel updates
the length after transferring data. A length pointer fault or
negative address capacity can therefore follow a successful data
copy, with consumed bytes absent from the next read. MSG_PEEK
preserves them in this case too.

Only these flags and unnamed stream pairs are supported. The
existing guest page and 2016-byte queue limits apply. Blocking
waits, out-of-band data and ancillary messages are excluded.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_socket_messages.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/socket_messages
python3 -I -S -B tests/check_disk_init_event_stack.py build/socket_messages/guest.elf
~~~

The [campaign](../tests/test_disk_init_socket_messages.py) checks
all six argument registers, overlapping payload and length output,
repeated peeks, EOF, zero-byte requests, partial transfers,
shutdown and error ordering. It compares both slots and endpoint
directions to Linux, then verifies PC and Q35 with saved replay.
Full Linux acceptance remains on hold.
