# POSIX queue attributes

The [attribute profile](../src/disk_init_mq_attributes.inc.hepta)
implements mq_getsetattr (245) on the preceding queue graph. It
returns a 64-byte x86_64 mq_attr with the old O_NONBLOCK bit,
maximum message count, maximum message size and current depth.
All four reserved words are zero. A null output pointer suppresses
the copy. Only O_NONBLOCK is mutable.

The input is captured first, including when it overlaps the output.
Linux applies a valid update before copying out the old state, so
a bad output pointer can return EFAULT after changing the flags.
Independent opens retain separate status. Duplicates share it, and
unlink leaves live descriptors usable.

This layer retains the [namespace bounds](disk-init-mq-open.md).
Data transfers and asynchronous notification remain outside this
stage. Full Linux acceptance remains on hold.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_mq_attributes.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/mq_attributes
python3 -I -S -B tests/check_disk_init_event_stack.py build/mq_attributes/guest.elf
~~~

The [campaign](../tests/test_disk_init_mq_attributes.py) checks
Linux output bytes, mutation ordering, overlap, invalid flags and
the user-page boundary. PC and Q35 verify shared and independent
opens with state replay after unlink and a failed copyout.
