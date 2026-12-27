# POSIX queue notification registration

The [notification profile](../src/disk_init_mq_notify.inc.hepta)
adds mq_notify (244) with SIGEV_NONE. This Linux notification
method registers exclusive ownership and intentionally sends
no signal. A second registration on either descriptor returns
EBUSY while the queue remains armed.

A null request removes the registration. The first successful
send to an empty queue consumes it, even for a zero-byte message.
A send into a nonempty queue leaves it armed. An unsuccessful
send leaves registration untouched. Unlinking a name does not
disarm a live queue. Closing a queue descriptor using close (3)
clears its registration, including a duplicated descriptor.

One word at offset 304 belongs to each queue. The close path
captures the queue identity before descriptor retirement and
only clears the word after a successful close.

Signal delivery, thread callbacks, descriptor replacement,
bulk closes and multiple tasks remain outside the registration
model. The [transfer bounds](disk-init-mq-transfer.md) still
apply. Full Linux acceptance remains on hold.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_mq_notify.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/mq_notify
python3 -I -S -B tests/check_disk_init_event_stack.py build/mq_notify/guest.elf
~~~

The [campaign](../tests/test_disk_init_mq_notify.py) checks
independent Linux queues, both slot assignments, invalid methods,
a second owner, removal and the empty-to-nonempty transition.
Both guest boards verify close, duplicate close, repeated sends
and unlink with replay of saved state.
