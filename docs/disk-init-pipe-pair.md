# Anonymous byte-stream pipes

This six-provider profile adds x86-64 `pipe` (22) and `pipe2`
(293). The allocator needs two distinct open file descriptions,
two descriptors and a free inode. It checks both descriptor
generations and both object generations before publishing the
pair in user memory. The read and write ends use separate access
modes and status words. Both endpoints report FIFO mode 0600
and one link. The final close retires the anonymous inode.
The file-mode checks used by the three providers accept the new
mode so a pipe does not block later namespace operations.

The [HIA implementation](../src/disk_init_pipe_pair.inc.hepta)
stores a circular queue in the inode's 4,096-byte page. The
anonymous tag holds its read offset and occupancy. It shares
no additional task or process storage. Scalar reads take the
available prefix and return zero after all writers close and
buffered bytes are consumed. Writes up to the page size commit
atomically. Poll and select use the live endpoint modes, shared
open file descriptions, queued byte count and peer lifetime.

The supported flags are `O_NONBLOCK` and `O_CLOEXEC`.
A nonblocking call returns `EAGAIN` on an empty live reader or
an atomic write that needs more room. Operations requiring sleep,
packet or notification pipes, writes larger than the ring,
vector I/O and broken-pipe signal delivery return `EOPNOTSUPP`.
This profile has no scheduler wakeup, configurable pipe sizes or
full Linux pipe page accounting. Earlier profiles retain their
existing objects and full Linux acceptance remains on hold.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_pipe_pair.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/pipe_pair
python3 -I -S -B tests/check_disk_init_event_stack.py build/pipe_pair/guest.elf
~~~

The [campaign](../tests/test_disk_init_pipe_pair.py) compares
every hosted frame, context and user byte against independently
computed ring contents. It covers both inode slots, all pair
output offsets, short reads, wraparound, exhausted space and
generation failures. The Linux child uses real pipes and
normalizes only allocated descriptor numbers in the output pair.
The PC and Q35 runs exercise duplicated writer lifetime, buffered
data after close, EOF, hangup, inode reuse and close_range. Both
runs compare all 4,096 user bytes on replay.
