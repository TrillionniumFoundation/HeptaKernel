# Integer options on UNIX socket pairs

The [event provider](../src/disk_init_socket_options.inc.hepta)
adds x86-64 setsockopt (54) and getsockopt (55) at SOL_SOCKET
for anonymous AF_UNIX stream pairs.

SO_REUSEADDR, SO_DONTROUTE, SO_BROADCAST and SO_KEEPALIVE retain
a boolean per endpoint. Duplicate descriptors share that state.
An endpoint's settings leave its peer unchanged. The options use
bytes in the pair header before the queue payload. Reallocation
resets the settings. These flags expose the stored socket settings
without implementing network routes or keepalive timers.

SO_TYPE and SO_DOMAIN report SOCK_STREAM and AF_UNIX. SO_PROTOCOL
and SO_ACCEPTCONN report zero. Setting those four read-only options
returns ENOPROTOOPT after validating the integer input. Other
options and levels are outside the profile.

The get operation copies at most four bytes and stores the actual
length after copying the value. A zero capacity leaves the value
pointer untouched. Negative lengths and short set inputs return
EINVAL. Both operations use the x86-64 low 32 bits for integer
arguments and preserve the full width of pointers.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_socket_options.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/socket_options
python3 -I -S -B tests/check_disk_init_event_stack.py build/socket_options/guest.elf
~~~

The [campaign](../tests/test_disk_init_socket_options.py) compares
length boundaries, overlapping output fields, read-only options,
normalization of nonzero integers, endpoint isolation and both
supported protocol numbers against Linux. PC and Q35 test a
duplicate descriptor and replay the complete guest result.
Full Linux acceptance remains on hold.
