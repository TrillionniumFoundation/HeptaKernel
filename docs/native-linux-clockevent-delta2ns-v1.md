# Clock event tick-to-nanosecond conversion in HIA

Status: source candidate; compiler, host and CI qualification are pending.

This module implements the arithmetic of Linux `clockevent_delta2ns` and
`cev_delta2ns` at commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`.
The selected target is x86_64 LP64 with unsigned 64-bit `unsigned long`, 32-bit
`clock_event_device.mult` and `clock_event_device.shift`, and 64-bit `do_div`
numerators. Complete upstream files are retained with their type and division
definitions.

## Entries and output

| Export | Raw scalar arguments | View | Result |
| --- | --- | --- | --- |
| `native_linux_clockevent_delta2ns_v1` | latch, mult, shift | exclusive 16-byte mutable view | raw status |
| `native_linux_cev_delta2ns_v1` | latch, mult, shift, ismax | exclusive 16-byte mutable view | raw status |

The first entry calls the second with zero `ismax`. Both write nanoseconds as
little-endian u64 at offset 0 and the corrected multiplier as little-endian u64
at offset 8. The correction is observable: a normalized zero multiplier becomes
one, matching Linux's assignment to `evt->mult`. Integration must apply that
returned field to its clock-device state. This module owns only supplied values
and the supplied view.

Raw latch remains a full u64. Mult and shift use their low 32 bits. Every nonzero
raw ismax is true, including values whose low 32 bits are zero. A normalized
shift below 64 is required. An exact 16-byte view is checked before scalar
arithmetic. Wrong shape or shift returns raw EINVAL (18446744073709551594)
without writing any output byte. A successful conversion returns zero.

## Arithmetic preserved

1. Shift latch left in u64 arithmetic; use the reverse shift to detect discarded
   bits and replace an overflowing scaled value with U64_MAX.
2. Replace zero mult with one and form rounding = mult - 1.
3. Add rounding only when U64_MAX - scaled is **strictly greater** than rounding,
   and either ismax is false or mult is at most 2^shift.
4. Divide the resulting u64 by the corrected u32 multiplier.
5. Return the greater of the quotient and 1000 nanoseconds.

For latch = U64_MAX - 2, mult = 3 and shift = 0, the strict comparison suppresses
rounding. The result is 6148914691236517204. Replacing it with a non-strict
comparison changes the result and is covered by a literal test case.

For latch = 7001, mult = 7 and shift = 0, minimum conversion returns 1001ns;
maximum conversion returns 1000ns. For latch = 3, mult = 7 and shift = 63,
saturation precedes division and yields 2635249153387078802ns.

## Structure and verification plan

The HIA text contains three functions, 21 blocks and 152 instructions. The two
exports share a single computation path. The private restoring divider is a
name-only copy of the qualified clock-mult-shift divider. Its divisor is always
between 1 and U32_MAX, so every loop remainder fits within 33 bits. There are
exactly 64 division rounds, at most three active source frames, and at most 16
output stores after all rejection branches.

The independent reference model uses a mathematical overflow threshold and
Python integer division. The case generator covers every valid shift, overflow
edges, the strict rounding edge, frequency-policy thresholds, zero-multiplier
correction, high-bit aliases, raw boolean truth, invalid view shapes and a fixed
deterministic corpus. Eighteen literal goldens are stored separately.

Source controls will check full output roots and outside guards, both exported
entries, source regeneration, typed operand and block contracts, divider loop
states, and semantic mutations. Only actual completed phases will advance the
validation record. The full-system rewrite gate remains open until integration
and system-level behavior are demonstrated.
