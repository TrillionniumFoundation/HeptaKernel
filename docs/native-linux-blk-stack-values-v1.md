# Linux copied stack-limit arithmetic candidate

This ordinary LP64 native HIA candidate qualifies the complete copied
numeric calculation of `blk_stack_atomic_writes_limits`, including the
original head/tail checks, start-sector alignment test, boundary
divisibility and chunk sizing. The selected original functions act on
queue-limit scalar structure fields; the candidate instead reads a
fixed numeric record and writes a separate result. No actual atomic
write, storage transaction, queue mutation, driver, device, or kernel
operation is implemented.

The 88-byte input has eleven LE u64 values: start sector, top chunk
sectors, top hardware maximum bytes, top hardware minimum unit,
top hardware maximum unit, top hardware boundary, bottom hardware
maximum bytes, bottom hardware minimum unit, bottom hardware maximum
unit, bottom hardware boundary, and normalized bottom feature (0/1).
All except the sector must fit u32; the feature must be 0 or 1.
The 32-byte result has four LE u64 quantities: resulting top hardware
maximum, minimum unit, maximum unit, and boundary. A source-defined
unsupported case writes the original four zeros as a successful copied
calculation; it is not an adapter failure. Invalid buffer shape or
width returns -EINVAL as u64 without writing. Buffers must be valid
and separated.

The candidate preserves sentinel-first-stack behavior, head boundary
divisibility, tail compatibility checks, original start-sector mask,
and the checked u32 sector-to-byte shift with overflow fallback to raw
chunk sectors. The original `max_pow_of_two_factor` function body
returns the lowest set bit (including 1 for input 1), despite prose
in its source comment. Numeric parity follows the actual body.

The C oracle compiles the original exact function bodies and relevant
macros with two optimization levels and minimal scalar structure
adapters. The original overflow macro's unsigned-negative and mixed
signedness warning cases are allowed; the macro remains unchanged.
The independent Python model computes divisibility directly. Replay:

```sh
python tests/test_linux_blk_stack_values_v1_native.py \
 --compiler /path/to/qualified-disjoint-compiler \
 --build /path/to/empty-build \
 --original /path/to/pinned-source-files
```

The upstream directory contains the six locked basenames.
This is not a live queue update or a change to any device capability.
