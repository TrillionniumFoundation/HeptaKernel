# UNIX stream scatter and gather messages

The [event provider](../src/disk_init_socket_vectors.inc.hepta)
adds x86-64 sendmsg (46) and recvmsg (47) on anonymous UNIX
stream pairs. It decodes a 56-byte user msghdr, checks the
name and vector count, and uses the same queue and vector
transfer functions as scalar messages and readv or writev.
The saved argument registers are restored after the transfer
on success and error.

The receive path reports an empty address for a supplied name
buffer and clears msg_controllen and msg_flags. MSG_PEEK leaves
queued data in place. MSG_DONTWAIT and MSG_NOSIGNAL follow the
connected-stream profile. Send control messages, descriptor
passing, sleeping, out-of-band payloads and network endpoints
are unsupported. Fields, vectors and transferred bytes must fit
in the single user page. The single-message limit is 1024
vectors before applying that page bound.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_socket_vectors.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/socket_vectors
python3 -I -S -B tests/check_disk_init_event_stack.py build/socket_vectors/guest.elf
~~~

The [campaign](../tests/test_disk_init_socket_vectors.py) checks
the full register block, page and context. A Linux child exercises
short and empty elements, bad headers and vectors, length limits,
peeks, EOF and write shutdown. PC and Q35 scatter a gathered
message twice before observing EAGAIN, then verify peer shutdown
and replay the saved state.
Full Linux acceptance remains on hold.
