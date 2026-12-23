# Linux jiffies64 conversions to nanoseconds and milliseconds

This component implements the x86-64 LP64 arithmetic of `jiffies64_to_nsecs`
and `jiffies64_to_msecs` from the fixed Linux source commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`.
Its two public HIA entries accept a full u64 tick value, a supplied HZ profile,
and an eight-byte mutable output.

## Arithmetic contract

Linux generates the rational constants in `kernel/time/timeconst.bc`. For a
unit scale `U` of 1,000,000,000 or 1,000 it computes
`g = gcd(HZ, U)`, `NUM = U / g`, and `DEN = HZ / g`.
The generic C expression multiplies in unsigned 64-bit arithmetic before
division. The required output is therefore

```text
((ticks * NUM) modulo 2^64) / DEN
```

where the final division rounds down. Computing the entire expression with
unbounded integers and wrapping only its final answer changes the Linux
result for large inputs. Using the unreduced numerator and denominator also
changes the wrap point. The implementation retains Linux's reduced constants
and multiplication order.

When HZ divides the unit scale, the generated denominator is one. The same
expression equals the original direct-multiplication branch, including u64
wrap. The 64-bit milliseconds function rounds down; its result must retain all
64 bits.

## HIA implementation

The wrappers select the fixed unit constant and call a shared conversion
function. That function validates the output length first, normalizes the
supplied profile to its low 32 bits, and requires `12 <= HZ < 12288`, the
range admitted by the pinned `include/linux/jiffies.h`.

A private positive-integer binary GCD helper derives the exact generated
constants. Its operands start at the selected unit and admitted HZ. Common
powers of two are factored into a scale, each odd normalization preserves the
GCD, and the ordered subtraction strictly reduces the remaining positive
pair. The final GCD is nonzero and at most HZ. The converter divides the unit
and HZ by that GCD before applying the wrapped multiplication and final
division. All three divisors fit in u32.

The divider is the existing 64-round unsigned divider from the accepted
nanoseconds-to-jiffies source, with only its private function name changed.
The implementation stores the result as eight little-endian bytes after
successful computation. An invalid profile or output length returns the raw
u64 representation of `-EINVAL` and preserves the entire output.

## Qualification state

This is an unexecuted source draft. Source/model/typed-HIA-text checks,
independent ABI metadata, ordinary compilation, complete guarded native
observations and saved-data verification must retain their own measured
results. The caller must bind the supplied HZ to the actual kernel
configuration when integrating this arithmetic into a configured kernel.
