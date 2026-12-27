# vmsplice from a pipe into user memory

The [HIA provider](../src/disk_init_pipe_vmsplice.inc.hepta)
implements x86-64 `vmsplice` (278) for the pipe-to-user direction.
It validates flags before descriptor lookup and imports the vector
before choosing the transfer path. Zero aggregate length returns
zero. A live empty pipe requires `SPLICE_F_NONBLOCK` to return
`EAGAIN`. A closed and empty input returns EOF. Buffered reads
use the existing circular queue and checked scatter implementation.

This profile has no support for retaining user pages after syscall
return. A nonempty request to send user pages into a pipe returns
`EOPNOTSUPP`. The same result applies when a call would need to
sleep or a destination would destroy a vector entry still needed
for the transfer. No page ownership changes are simulated.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_pipe_vmsplice.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/pipe_vmsplice
python3 -I -S -B tests/check_disk_init_event_stack.py build/pipe_vmsplice/guest.elf
~~~

The [campaign](../tests/test_disk_init_pipe_vmsplice.py)
checks 818 hosted frames and 158 real Linux operations for both
anonymous inode slots. It covers high argument bits, empty vectors,
overlapping spans, short reads, metadata faults and invalid flags.
Both virtual boards execute 12 calls and replay the saved state.
Full Linux acceptance remains on hold.
