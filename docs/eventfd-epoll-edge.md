# Bounded eventfd EPOLLIN edge subscription (HOLD)

One serialized slot for a known eventfd and a fixed EPOLLIN | EPOLLET
interest. The caller owns three disjoint buffers and invokes the
[counter](eventfd-counter.md) separately. This is not a guest epoll
syscall, a descriptor table, or a wait queue.

All fields are little-endian u64. The 16-byte request is (operation,
readable), where readable is 0 or 1 as obtained from the counter.
The 16-byte state is (registered, pending) and requires 0 ≤ pending ≤
registered ≤ 1. The first 16 reply bytes are (status, event mask), with
status also returned as u32. Short reply capacity returns internal code
1 with no access; malformed requests or state return EINVAL.

- **0 ADD:** initialize the pending bit from readiness. Reject an existing
  registration with EEXIST.
- **1 MOD:** refresh the same interest and enqueue if readable; an already
  pending wake can remain queued until delivery checks current readiness.
- **2 DEL:** clear registration and pending. MOD and DEL reject absent
  registration with ENOENT.
- **3 NOTIFY:** call after a successful counter write. Queue one wake if
  registered, regardless of level; multiple notifications coalesce.
  A successful write, including zero when already readable, may trigger
  another edge without an intervening unreadable state.
- **4 TAKE:** recheck current readiness, return EPOLLIN only if both pending
  and readable, and clear pending. A prior read may drain the object before
  delivery; taking readiness without a new notification does not keep
  delivering the same edge.

Validation uses raw local Linux eventfd-backed epoll with a fixed interest,
and invokes the native HIA counter and subscription separately at the same
operation boundaries. Both ordinary and semaphore counter modes are
exercised. The directed trace includes empty writes, nonempty zero writes,
coalescing, MOD, deleting queued subscriptions, and read-before-delivery.
A separate finite-domain shape suite and compiled semantic controls are
included. This does not implement callback registration against a wait queue,
sleep/wake synchronization, EPOLLOUT, EPOLLONESHOT, epoll nesting,
descriptor reuse or identity, or guest publication.

Run `python3 -I -S -B tests/test_eventfd_epoll_edge.py COMPILER NEW_OUTPUT_DIR`.
