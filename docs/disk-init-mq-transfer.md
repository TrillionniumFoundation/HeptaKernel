# POSIX priority queue transfers

The [transfer profile](../src/disk_init_mq_transfer.inc.hepta)
adds mq_timedsend (242) and mq_timedreceive (243) to the
[queue namespace](disk-init-mq-open.md). Each accepted send
occupies one slot, including a zero-length message. The receiver
chooses the largest priority, breaking ties by the lowest live
sequence number. An empty queue resets the sequence counter.
A counter overflow returns EOVERFLOW without changing the queue.

Each queue retains its count at byte 16 and sequence at byte 32.
Up to ten records begin at byte 320. A record occupies 344 bytes
including sequence, size, priority and 320 payload bytes. The
current depth drives mq_getsetattr and poll. Queue state remains
available through existing descriptors after unlink.

A full nonblocking send or empty nonblocking receive returns
EAGAIN. A blocking operation that would wait returns ETIMEDOUT
for an absolute deadline of zero. Other waits return EOPNOTSUPP.
The timeout structure is validated before queue access. The
receiver removes a message before returning EFAULT on a bad output
pointer. It copies priority before payload, including when the
buffers overlap. A send validates its input before reporting a
full queue.

The profile inherits the limits of the namespace. It does not
implement sleeping, asynchronous notification, or cross-task
delivery. Full Linux acceptance remains on hold.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_mq_transfer.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/mq_transfer
python3 -I -S -B tests/check_disk_init_event_stack.py build/mq_transfer/guest.elf
~~~

The [campaign](../tests/test_disk_init_mq_transfer.py) compares
priorities, FIFO ordering, empty and full queues, message sizes,
invalid times, zero-length messages and copyout failures with
Linux. Both guest boards create two independent descriptions,
fill and unlink a queue, read it in priority order and replay
the resulting pages.
