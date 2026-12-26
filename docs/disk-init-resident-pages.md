# Private data page residency

The [resident_pages profile](../src/disk_init_resident_pages.inc.hepta)
extends [sigaltstack](disk-init-sigaltstack.md) with x86-64 msync
(26) and mincore (27). The published 4096-byte data page at
0x600000 is eagerly resident. It is private, unlocked and has no
backing file to synchronize. A valid mincore query stores exactly
one byte in that page. A valid msync checks the mapping and
flags, leaving the page unchanged.

The implementation checks alignment, length rounding, unsigned
wraparound, the 48-bit user address limit and vector bounds. A
nonempty range starting below the published user window is
unmapped. Other mappings and requests spanning additional pages
are outside this profile and return EOPNOTSUPP without partial
vector writes. File-backed writeback, eviction, swapping, arbitrary
VM walks and multi-page queries remain open. Default images and
full Linux acceptance remain unchanged.

See Linux [mm/mincore.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/mincore.c)
and [mm/msync.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/msync.c).

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_resident_pages.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/resident_pages
~~~

The [campaign](../tests/test_disk_init_resident_pages.py) compares
360 direct Linux calls on a populated private anonymous mapping,
including the complete page after each call. Host checks sweep
every destination offset and both boundaries. PC and Q35 each
compare 17 results and the whole user page, then replay the saved
observations.
