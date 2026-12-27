# Separate event provider

The [event partition](../tools/build_disk_init_event_ops.py)
keeps the [event_select](disk-init-event-select.md) user frame,
file operations, process operations and accounting objects
byte-identical. It splits the former metadata object into
103-metadata-ops.o and 106-event-ops.o. The new
[HIA routing code](../src/disk_init_event_ops.inc.hepta) keeps
event allocation in the existing file graph. Event operations
import only before_xattr and file_fd from that graph.

Provider 103 now has 76 functions and 2,366 operations. Provider
106 has 58 functions and 1,565 operations. Six shared helpers
are present in both units. The builder checks that both call
graphs cover the complete source and that their overlap is
exactly the intended helper set. Each exported signature must
match the importing declaration. The original profile and
earlier defaults keep their existing five-unit builds.

The source transformation accepts the five original sources in
the same order. It appends the events unit after accounting.
Subsequent profiles can call build_six with six ordered pins.
Full Linux acceptance remains on hold.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_event_ops.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/event_ops
~~~

The [campaign](../tests/test_disk_init_event_ops.py) checks
retained bodies, shared definitions, native ABI records, linked
targets and seven rejection cases per ordinary object. The
mixed event workload covers 1,984 hosted frames, 245 direct
Linux comparisons and 14 guest returns on each of PC and Q35.
Both runs compare all user bytes again during replay.

## Stack verification

~~~sh
python3 -I -S -B tests/check_disk_init_event_stack.py build/event_ops/guest.elf
~~~

The [standalone stack check](../tests/check_disk_init_event_stack.py)
follows the linked native usercopy frame through metadata, events and
file operations. This build reaches 67,144 bytes from frame entry.
Including eight caller bytes and the existing threefold margin plus
4,096 bytes requires 205,552 of the 262,144 syscall stack bytes.
The integrated boot image requires its own complete boot, fault,
syscall and callback proofs with the exact linked addresses.
