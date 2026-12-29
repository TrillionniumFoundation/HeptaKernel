# Complete copied numeric unit-limit validation in ordinary HIA

Pinned Linux `blk_validate_atomic_write_limits` calls the original
boundary-compatibility and downstream unit-size helpers. The candidate
implements the complete numeric branch result on a fixed copied record,
linking two already-qualified ordinary HIA providers for boundary
divisibility and guaranteed BIO bytes. No actual atomic write, queue
mutation, storage transaction, configuration update or device access is
implemented.

Input is nine LE u64 fields (72 bytes): maximum segments, logical block
size, maximum hardware sectors, hardware maximum write bytes, hardware
minimum unit bytes, hardware maximum unit bytes, hardware boundary
bytes, chunk sectors, and normalized feature value. Segments must fit
u16, numeric limit fields u32, and feature 0/1.

Output is four LE u64 fields (32 bytes): original maximum sectors,
minimum unit, maximum unit, and boundary sectors. Original unsupported
branches produce four numeric zeros with success rather than an outer
error. The original downstream power-of-two floor has an undefined
zero-extent domain; if the original branch reaches it with zero extent,
the explicit adapter returns -EINVAL as u64 and leaves output untouched.
Width/shape invalidity also yields that adapter refusal. Valid buffers
must be separate. The 4 KiB page profile is fixed as in the previously
qualified numerical capacity provider.

Two real typed HIA imports emit genuine `R_X86_64_PLT32` relocations
and each required provider is independently built and checked against
its previous accepted source and object identities. Missing either
provider independently causes link refusal. Both link orders compare
the exact original combined C functions at GCC O0/O2, independent
Python, and actual HIA outputs. Original `WARN_ON_ONCE` is represented
only by its boolean condition, not warning side effects. Compiled
mutations test branch behavior and two source-defined zero/undefined
classes remain distinct.

Replay:

```sh
python tests/test_linux_blk_validate_unit_v1_native.py \
 --compiler /path/to/qualified-disjoint-compiler \
 --build /path/to/empty-build \
 --original /path/to/pinned-source-files
```

The upstream directory contains six pinned basenames. No real device or
production integration is claimed.
