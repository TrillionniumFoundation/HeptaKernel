# An inherited pipe across native fork, exit and wait

Use the [blocking wait](x86-process-wait-v1.md) toolchain and entry
objects. Run the following from the checkout.

```sh
python3 -ISB tests/test_x86_process_pipe.py \
  --compiler ../toolchain/compiler --gate ../mixedgate/irq-switch.o \
  --entry ../mixedgate/user-frame.o --syscall ../mixedgate/syscall-capture.o \
  --qemu ../toolchain/qemu --output ../new-pipe-captures
```

For the committed version set the output to
`validation/x86-process-pipe-20261226` and append `--replay`.

## Data flow

Before fork, pipe2 with O_NONBLOCK returns the two 32-bit descriptors 3
and 4 in user memory. The fork path copies the descriptor mask before
publishing the child. The two masks reference a common one-word queue.
Each process closes the opposite endpoint. A write on the parent's
closed descriptor fails with EBADF. An empty read returns EAGAIN while
the child still has a writer. The child independently verifies EBADF
on its closed reader, writes eight bytes and erases its own user buffer.

The parent blocks in wait4. Child exit drops the writer before publishing
the status. The parent may still read the buffered word. Only the next
read returns EOF. After closing the reader the parent gets EBADF and its
last wait returns ECHILD. Every open, transfer, error and close goes
through SYSCALL. The final image of the supervisor arena must have both
masks, occupancy and stored word cleared. The parent page retains the
transferred bytes and the child page retains none of them.

The Linux reference uses pipe2, fork, a second synchronization pipe and
waitpid to enforce the empty read before the child writes. It checks the
same errno values, exit status, data, EOF and closed reader.

## Bounds

There are 29 calls per positive boot and 696 over 24 PC/Q35 runs plus
four pre-entry refusals. Each successful run also executes 62 timer
preemptions, two yields, blocking wait and exit on one vCPU. The base
process, fork and wait archives remain independently replayable.

The implementation covers one preallocated pipe, two tasks, fixed
descriptor numbers, a fixed user buffer and one eight-byte record.
There is no blocking pipe I/O, arbitrary descriptor allocation, byte
stream buffering, signal delivery or concurrent writer arbitration.
It runs separately from the disk-init workloads. Full Linux acceptance
remains on hold.
