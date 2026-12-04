# Linux reference: blocked read, final close, and numeric FD reuse (HOLD)

This standalone host check complements the [bounded guest close and lease
drain](vfs-guest-close.md), whose regular-file oracle holds a private duplicate.
Here no duplicate of the original read end exists.

For each of 64 independent histories, a thread starts a one-byte blocking
read on an empty pipe. Before closing the read descriptor, the controller
observes that exact syscall and descriptor in the thread's self-procfs data
and requires a pipe-read wait channel. Merely starting a thread or entering
the syscall is not sufficient: the read must have resolved the old pipe.

1. The controller closes its last original read descriptor. A fresh read
   of that number fails with `EBADF`.
2. It binds that exact fd number to an unrelated pipe already containing a
   distinct byte, then closes the replacement's original fd number.
3. It writes the old byte to the original pipe. The waiting syscall
   completes with that byte, while a fresh read of the reused number returns
   the new pipe's byte.
4. A subsequent write to the original pipe fails with `EPIPE`; the old read
   no longer keeps a reader alive. This does not show allocator reuse.

Run on Linux x86-64 from the repository root:

```sh
timeout 30s python3 -I -S -B tests/test_linux_fd_inflight_close.py
```

This gate requires self-thread access to `/proc/self/task/*/{syscall,wchan}`
and a kernel that exposes the wait channel as `pipe_read` or
`anon_pipe_read`. It fails rather than treating a missing observation as a
pass. The wait proves ordering; elapsed time is not measured as a result.

This is a Linux comparator for an already-resolved blocking pipe read,
not a guest implementation, common lease ABI, or proof for other syscall
types. Guest async completion, backing reclamation, and SMP remain open.
