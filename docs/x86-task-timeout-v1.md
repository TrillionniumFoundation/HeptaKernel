# Timed waits on the x86 ready set

The HIA [timeout extension](../src/x86_task_timeout_v1.inc.hepta) adds
sleep deadlines and explicit cancellation to the [fixed task slots](x86-ready-set-v1.md).
The caller supplies the current unsigned 64-bit tick value. Use monotonically
advancing ticks even when the count wraps. Service each finite deadline
less than half a counter cycle after expiry.

The reference subset is Linux 7.3.4
[schedule_timeout](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/time/sleep_timeout.c)
and its [jiffies ordering](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/jiffies.h).
Remaining time is the positive part of deadline minus current ticks,
interpreted as a signed 64-bit difference. LONG_MAX denotes an indefinite
wait. The internal API rejects negative intervals with EINVAL. Linux has
separate handling for negative arguments. There is no timer interrupt
registration, automatic scan, timer wheel, clock calibration or sleep syscall
in this unit.

## Storage and calls

Supply 1,536 zero-initialized bytes of aligned, writable, cacheable RAM.
The original four entries use the initial 512-byte view. Each of the 64
tasks has a 16-byte record in the remaining 1,024 bytes. Arguments and
results are 64-bit words. Interpret negative results as errno values.

* f5(base, 1536, ticket, now, delay, state) arms a deadline and publishes
  interruptible (1) or uninterruptible (2) sleep intent. One indicates
  success. Only one wait may be armed per dispatch. A second arm returns
  EBUSY. An unowned current word returns ESTALE. The owner must recheck
  its condition and commit the handoff with f3 operation 3. Even a zero
  interval needs the matching expiry operation.
* f6(base, 1536, ticket, now, cancel) uses the original dispatch ticket.
  Pass zero to expire a due timer or one to finish early. Success returns
  the remaining ticks, including zero for an expired timer. EAGAIN means
  the deadline has yet to arrive or a transition is in flight. Retry a
  contended operation. ESTALE means there is no live matching timer.
  Close every timer before arming the next wait, even after an independent
  wake. Only the scheduler decides when another event permits cancellation.

A per-slot locked compare-and-exchange reserves the timer before the
sleep transition. Bit 63 denotes the reservation. A live tag records the
ticket, sleep mask and indefinite bit. The finalized tag keeps the ticket
and bit 7. A completion may clear the exact owned sleeping word or its
released counterpart. A newer dispatch cannot match either. The caller
must keep memory mapped and may neither reset the table nor reuse an
exhausted generation.

## Reproduction

```sh
python3 -I -S -B tests/test_x86_task_timeout.py --compiler "$K" --rounds 600000
```

The [native receipt](../validation/x86-task-timeout-20261226/race.json)
checks every word and both canaries against a deterministic state model.
The three-thread run races expiry and cancellation before, during and
after owner release. Each round requires exactly one completion and an
unchanged generation in runnable state. The relative win counts vary.

## Four-CPU guest

```sh
python3 -I -S -B tests/test_x86_smp_exchange.py --compiler "$K" --qemu "$Q" \
    --output validation/x86-smp-timeout-20261226 --timeouts --replay
```

The [guest campaign](../validation/x86-smp-timeout-20261226/summary.json)
uses two fixed CPU pairs, a common ready set and deterministic tick
arguments. Each owner publishes its timer before committing a switch.
Its partner tries a tick early, then either expires the timer exactly
on time or cancels with one tick remaining. A second completion must be
refused. Both CPUs acknowledge the round before attempting the next
claim. Of 44 PC and Q35 boots, four check refusal of the wrong CPU role
or storage size. The forty normal boots cover 81,920 expiries and
81,920 cancellations. Replay checks every dispatch ticket, final
timer record, progress flag and padding word. Interrupts are disabled
throughout this test. The virtual tick arguments exercise deadline
arithmetic independently of hardware interrupt delivery.
