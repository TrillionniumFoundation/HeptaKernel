# x86 runnable-token queue

This opt-in HIA primitive transports positive task tokens between native
threads. It is independent of the one-BSP IRQ guest. A scheduler must still
own the task lifetime, prevent duplicate submissions and arrange a wakeup
when a waiting CPU needs work.

## Contract

Allocate a private zeroed region of 1,040 bytes aligned to eight bytes
in ordinary write-back RAM. The kernel caller owns the mapping for every
concurrent operation. Never use a user-supplied address, MMIO or a
concurrent reset. The first two words are producer and consumer positions.
The remaining 64 slots each contain a sequence word and a task token.

* `f0(base, bytes, token)` returns one for a published enqueue.
  Tokens are integers from one through 2^63 − 1.
* `f1(base, bytes)` returns a positive token after releasing its slot.
* Zero requests a retry. It may reflect a full or empty ring, an in-flight
  publication or a lost position race. It cannot establish global emptiness.
* Signed errors are EINVAL for bad arguments, EOVERFLOW for an exhausted
  position and EIO for a broken slot invariant. On EIO the caller must
  quarantine the queue. A claimed position is never rolled back.

## Ordering and progress

For position p the slot is p modulo 64, with even sequence 2 floor(p/64)
before publication and the next odd value while occupied. A successful
position compare-and-exchange gives one producer or consumer ownership.
The consumer cannot pass an unpublished head. A producer cannot reuse an
unreleased slot. The slot payload is cleared before the next even sequence
becomes visible. The position counters stop before wraparound.

The checker binds the compiled object and verifies seven x86-64 locked
CMPXCHG instruction sites, including the compare-with-zero reads. All
shared ring accesses use this instruction. Each attempt is bounded.
A descheduled owner can delay unrelated tasks behind its pending slot.
There is no lock-free progress guarantee or recovery from a stopped owner.

## Reproduction

```sh
python3 -I -S -B tests/test_x86_run_queue.py \
  --compiler "$K" --rounds 500000
```

Use the pinned kernel compiler from
[the rebuild guide](disk-init-integrated-compat.md). The test compares
100,000 sequential operations against a deque, checks deliberately delayed
publication and retirement, and runs six pthread configurations. Workers
check that every submitted token is consumed once and that the relaxed
payload write preceding enqueue is visible after dequeue. With one consumer,
the harness also checks per-producer FIFO order. Retry counts vary.

The [recorded run](../validation/x86-run-queue-20261226/threads.json)
is a host execution of the compiled object. It does not qualify CPU
bring-up, IRQ preemption, task migration, RCU or the full concurrency gate.

## Bounded state exploration

```sh
python3 -I -S -B tests/test_x86_run_queue_model.py
```

The [independent model](../tests/test_x86_run_queue_model.py) explores
sequentially consistent atomic steps with two slots, two producers, two
consumers and four reservation tickets per side. It assigns a symbolic
token to each producer reservation and factors out worker identity. It
includes stale position samples, failed claims, stalled publication,
delayed retirement and out-of-order returns after FIFO reservations.

The [saved result](../validation/x86-run-queue-20261226/model.json)
has 6,787 reachable states and 24,436 transitions. Every state has at
least one path to a fully drained ring. This existence property allows
starvation. Three altered algorithms fail the ownership invariant when
they ignore a failed CAS, publish before writing or retire before clearing.
The model abstracts the 64-slot algorithm and assumes sequential
consistency. It does not establish compiler equivalence or weak memory
behavior. The [two-CPU test](x86-smp-exchange-v1.md) checks compiled
operations separately.
