# Bounded single-owner eventfd counter (HOLD)

This HIA component provides a nonblocking eventfd counter and a level
readiness snapshot. It is a host-callable x86-64 native object, not
`eventfd(2)` guest syscall dispatch or a file-descriptor implementation.
The caller owns three disjoint buffers, keeps them live and unmoved through
the call, and serializes access to state.

| Buffer | Little-endian u64 words |
| --- | --- |
| Request, exactly 24 bytes | operation, transfer width, value |
| State, exactly 16 bytes | counter (0..2^64-2), semaphore mode (0 or 1) |
| Reply, first 24 bytes | status, result, poll mask |

The u32 return repeats the status; capacity below 24 returns the internal
protocol status 1 without touching any buffer. Invalid shapes, modes or
requests report Linux x86-64 EINVAL (22) and no state change. No caller
memory access is represented by the scalar width; it models the transfer
size accepted by the target operation.

- Read (operation 0): width at least eight and value zero. Returns EAGAIN
  (11) if empty. Otherwise returns the counter and resets to zero, or
  returns one and decrements under semaphore mode.
- Write (operation 1): exactly eight bytes. Rejects UINT64_MAX. Fails with
  EAGAIN if the addition would exceed 2^64-2. Returns eight on success;
  zero-valued writes are valid.
- Poll (operation 2): width and value zero; returns POLLIN (1) while the
  counter is nonzero, POLLOUT (4) while it is below the limit. The mask is
  returned on success and EAGAIN. This is an instantaneous value, not
  epoll state, wait registration, or notification.

The native campaign covers malformed in-memory shapes and preserves reply
and state canaries. The host differential compares real Linux eventfd
reads, writes and poll after each transition across two modes and 16
seeds, including saturation and EAGAIN. It tests short writes and
oversized reads; oversized-write rejection is exercised by the native
model and a compiled mutation control, but not assumed across historical
host kernels. See [eventfd(2)](https://man7.org/linux/man-pages/man2/eventfd.2.html).

Not covered: descriptor installation/closing and lifetime, syscall and
user-copy wiring, blocking wakeups, concurrency, signaling by kernel
producers and overflow/error readiness, epoll, and whole-Linux acceptance.
Existing gates and compatibility ledger are unchanged.

Run `python3 -I -S -B tests/test_eventfd_counter.py COMPILER NEW_OUTPUT_DIR`.
