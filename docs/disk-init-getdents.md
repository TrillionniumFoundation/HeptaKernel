# Root directory enumeration

The [getdents profile](../src/disk_init_getdents.inc.hepta) adds
getdents and getdents64 for x86-64. It walks the current namespace
after validating the directory descriptor. The root contributes
. and .., followed by visible regular files and live directory slots.
Unlinked storage and unused slots stay hidden.

Each call writes complete, eight-byte-aligned records. The legacy
layout stores d_type in the last byte. The newer layout places it at
offset 18. Both retain untouched padding bytes. The cookie identifies
the following table slot and can be passed back to SEEK_SET. Aliases
share that position. If another record would not fit, the return
value counts only records already delivered. A first record that
does not fit returns EINVAL. An inaccessible first destination
returns EFAULT.

This profile enumerates the root only. The fixed directory table,
two regular-file slots and one-page copy range remain in force.
It does not reconstruct arbitrary Linux filesystem ordering or
filesystem-specific cookies. Full Linux acceptance remains on hold.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_getdents.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/getdents
python3 -I -S -B tests/check_disk_init_event_stack.py build/getdents/guest.elf
~~~

The [tests](../tests/test_disk_init_getdents.py) exercise both layouts,
short buffers, hidden slots, invalid names and sparse directory rows.
Linux reads come from a private tmpfs directory. The comparison checks
each inode against stat and the last continuation cookie against
SEEK_CUR, then compares names, types, lengths and padding. The PC and
Q35 tests switch layouts on duplicate descriptors and rewind for a
second scan.
