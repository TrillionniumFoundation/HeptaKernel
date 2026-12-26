# Sealing the transfer page

The [memory seal provider](../src/disk_init_memory_seal.inc.hepta)
extends [ustat](disk-init-ustat.md) with x86-64 mseal (462).
The guest has one permanently resident read-write transfer page.
A successful nonempty request sets task byte 122746. The seal is
idempotent and irreversible for the lifetime of the task. A
range crossing a hole fails before changing this byte. Existing
data writes remain legal.

The following calls check the same mapping and seal.

* mprotect (10) and pkey_mprotect (329) accept requests retaining
  the existing permissions before sealing. The guest does not
  allocate protection keys. The implicit key argument is -1.
* mremap (25) accepts a page-rounded unchanged range without
  a fixed destination. The return value is the existing address.
* munmap (11) accepts the known hole immediately after the page.

A seal prevents even otherwise valid same-permission or same-size
operations. Operations that would require page-table mutation
or moving the guest transfer area remain unsupported. This
profile does not implement general VMAs, address allocation,
mapping moves, protection key allocation or page removal. The
default build and full Linux acceptance remain unchanged.

See Linux [mm/mseal.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/mseal.c),
[mm/mprotect.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/mprotect.c),
[mm/mremap.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/mremap.c)
and [mm/vma.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/vma.c).

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_memory_seal.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/memory_seal
~~~

The [campaign](../tests/test_disk_init_memory_seal.py) checks
17,075 frames and 278 direct Linux comparisons. Its comparison
child creates a private two-page mapping and removes the second
page before exercising the first. The tests check the same calls
before and after sealing. PC and Q35 each verify 26 calls,
full-page output and saved replay.
