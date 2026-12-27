# Pipe-to-pipe splice and tee

The [HIA provider](../src/disk_init_pipe_splice.inc.hepta)
extends anonymous pipes with `splice` (275) and `tee` (276).
The calls require a readable input, a writable output and two
distinct pipes. The implementation validates flags, descriptor
modes and the null offsets required for pipe endpoints. A transfer
copies at most the requested length, available input and remaining
output space. Only `splice` advances the input queue. The source
and destination may wrap at different places.

The two independent 4,096-byte rings hold the transferred bytes.
This implementation does not share backing pages. It recognizes
the Linux splice hint flags and honors nonblocking selection on
either endpoint or the call. A transfer that needs to sleep,
requires broken-pipe signal delivery or uses a regular file as
the other endpoint returns `EOPNOTSUPP` in the supported setup.
Full Linux acceptance remains on hold.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_pipe_splice.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/pipe_splice
python3 -I -S -B tests/check_disk_init_event_stack.py build/pipe_splice/guest.elf
~~~

The [campaign](../tests/test_disk_init_pipe_splice.py)
checks 681 hosted frames. It compares the return values and both
remaining byte streams for 131 real Linux calls. PC and Q35 each
run 21 calls including reverse transfers, wrong offsets, invalid
flags, empty nonblocking streams and EOF after final close.
The replay checks all 4,096 user bytes.
