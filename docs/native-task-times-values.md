# Native supplied CPU-time snapshot

`native_task_times_snapshot_values` converts four supplied CPU-time counters to
the native x86-64 `struct tms` layout for `USER_HZ = 100`. The implementation is
HIA in the ordinary disjoint-buffer profile. The input is a 48-byte read root;
the output is a 32-byte exclusive mutable root. Both must be fully allocated,
live and disjoint for the complete call.

## Source behavior and units

The fixed Linux reference is commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`:

- [`kernel/sys.c`](https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/sys.c)
  obtains adjusted thread-group user/system times, reads the accumulated child
  user/system times, and converts each through `nsec_to_clock_t`.
- [`kernel/time/time.c`](https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/time/time.c)
  uses integer division when the nanoseconds-per-second constant is divisible
  by the user-visible tick rate.
- [`include/asm-generic/param.h`](https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/asm-generic/param.h)
  distinguishes the configured internal `HZ` from `USER_HZ`.
  [`include/uapi/asm-generic/param.h`](https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/asm-generic/param.h)
  supplies the default user rate of 100.
- [`include/uapi/linux/times.h`](https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/linux/times.h)
  fixes the four-field order. The native x86-64 long width and generic
  `__kernel_clock_t` definition give four signed 64-bit fields.

This component explicitly admits the native 64-bit, 100-tick value contract.
The caller binds that contract to its actual architecture and configuration.
The version and rate are complete 64-bit fields; a value whose low bits resemble
1 or 100 is not accepted unless the whole field matches.

## Record and output

All words use little-endian encoding.

| Input offset | Width | Meaning |
| --- | --- | --- |
| 0 | 8 | Version, exactly 1 |
| 8 | 8 | User tick rate, exactly 100 |
| 16 | 8 | Adjusted thread-group user nanoseconds |
| 24 | 8 | Adjusted thread-group system nanoseconds |
| 32 | 8 | Accumulated waited-for child user nanoseconds |
| 40 | 8 | Accumulated waited-for child system nanoseconds |

| Output offset | Width | Field |
| --- | --- | --- |
| 0 | 8 | `tms_utime` |
| 8 | 8 | `tms_stime` |
| 16 | 8 | `tms_cutime` |
| 24 | 8 | `tms_cstime` |

For every admitted unsigned 64-bit nanosecond value `n`, the field is exactly
`floor(n / 10000000)`. This is truncation toward zero for nonnegative values.
The largest result is 1,844,674,407,370 and fits a signed 64-bit output word.
The conversion needs no saturation, floating-point arithmetic or multiplication.
Its divisor is a positive constant, and every shift in the byte helpers is at
most 56 bits. All four conversions precede the first output store.

The caller supplies the already adjusted group totals and accumulated child
counters. Rounding individual threads before adding them changes results:
two six-millisecond values total one tick, while individually converting them
produces zero ticks each. Resource sampling and aggregation therefore precede
this value projection.

## Status and state

Success returns zero and replaces all 32 output bytes. A length, version or
rate refusal returns the 64-bit value `2^64 - 22` and leaves every output byte
unchanged. This is an internal record status. Input bytes remain unchanged.
The function has no persistent state, so reusing an output root fully replaces
the preceding result on each successful call. Caller exclusivity is required;
the four-field publication is not an atomic operation for concurrent readers.

## Qualification and integration

The author emits the HIA source from a pinned existing formatting helper.
The independent Python oracle uses integer quotient inequalities and signed
output packing. Its cases cover full-width inputs, tick boundaries, individual
field positions, invalid complete-width headers, ordinary record shapes,
aggregation-before-rounding and repeated output use.

Source and model checks are distinct from HIA compilation and ordinary native
execution. The source ABI records those native gates as pending until separate
observations are published. The HIA component does not obtain scheduler data,
identify a task group, acquire accounting locks or accumulate child-reap data.
The `times` syscall's separate elapsed-clock return, its successful-return
convention, optional user destination, native syscall routing, copy-out and
32-bit compatibility layout remain integration work. The complete Linux
rewrite retains its original scope and remains HOLD.
