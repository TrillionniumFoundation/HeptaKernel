# Immediate futex operations on the shared user page

The [futex word provider](../src/disk_init_futex_words.inc.hepta)
extends [thread addresses](disk-init-thread-addresses.md). It handles
the immediate paths of x86-64 futex (202), futex_wake (454) and
futex_wait (455) with aligned 32-bit words in the guest user page.

WAIT and WAIT_BITSET compare the current word to the requested value.
A mismatch returns EAGAIN. A match with a zero timespec returns
ETIMEDOUT. A match that would need a sleeping task returns EOPNOTSUPP.
WAKE and WAKE_BITSET return zero for a valid key because the single
task has no queued peers. The private wake key uses the user virtual
address without reading a word. Shared keys require a mapped word.
The newer syscalls validate the 32-bit size, private flag and bitmask.

WAKE_OP updates the second word using SET, ADD, OR, ANDN or XOR. The
provider supports signed 12-bit operands and shifted operands. An
unsupported operation leaves the word unchanged. An unsupported
comparison returns ENOSYS after the update. With no sleepers, either
comparison result wakes zero tasks.

The update runs in one single-task frame. Blocking waits, nonzero
deadline expiry, priority inheritance, NUMA flags, shared mappings
across processes and multi-CPU atomicity remain outside this profile.
The default image and full Linux acceptance remain unchanged. References
include the Linux [futex dispatch](https://github.com/torvalds/linux/blob/v6.18/kernel/futex/syscalls.c)
and [wait and wake implementation](https://github.com/torvalds/linux/blob/v6.18/kernel/futex/waitwake.c).

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_futex_words.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/futex-words
~~~

The [campaign](../tests/test_disk_init_futex_words.py) checks every
aligned offset, word boundaries, timeout validation and operand
encoding. Linux comparisons use zero deadlines or mismatches to avoid
sleeping and compare the complete page after each operation. PC and
Q35 check 28 returns, intermediate word values and the final page
before replay.
