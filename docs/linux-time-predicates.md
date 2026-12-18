# Linux time predicates in native HIA

The module `src/linux_time_predicates.hepta.in` implements eleven Linux time-comparison macros as ordinary callable HIA functions. Eight compare a pair of captured unsigned 64-bit values; three test a closed or half-open range. Each returns a canonical full machine word 0 or 1. All functions declare effects 0 and use no memory, calls, shifts, division, privileged instructions or timer I/O.

## Linux correspondence

The baseline is [Linux commit 7595a62](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/jiffies.h). The five explicit 64-bit variants are `time_after64`, `time_before64`, `time_after_eq64`, `time_before_eq64` and `time_in_range64`. The six generic variants add `time_in_range_open` and use the x86-64 LP64 width of unsigned long. Export names prepend `native_linux_` to those macro names.

Let M=2^64 and H=2^63. A cast of an unsigned difference d to the pinned signed 64-bit type is negative exactly when d>=H. The HIA implementation therefore uses wrapping subtraction and the high-bit mask. Inclusive comparison tests that the appropriate high bit is clear. Range checks combine those pure boolean results.

This identity holds for every unsigned 64-bit bit pattern. At an exact H separation, both strict directions return true and both inclusive directions return false, just as in the original Linux macros. Chronological ordering requires caller-established separations below H; these predicates do not define a total order around an unrestricted counter circle.

The functions consume already captured values. They do not reproduce the source macro's typechecking or multiple evaluation of argument expressions. Generic unsigned-long correspondence is qualified for LP64 only. No clock sampling, hardware timer, interrupt or scheduler activation is included.

## Actual verification

Two calls to the pinned original HIA compiler produced the same 7,936-byte ELF object `b38e3750cb4dcdb10f8755ed76340e36ab9efe65`. Both returned 0 with empty stderr. The original canonical reader checked all 3,118 text bytes, all 3,552 ABI metadata bytes, eleven public wrappers, effects 0, and no imports or external CALL relocations.

One GCC 14 build and one native process then passed **1,523,456 calls**: 165,088 pair cases across eight exports and 67,584 range cases across three exports. Every call agreed with both the eleven verbatim upstream macros and an independent oracle using ordered, non-underflowing ordinary differences. The matrix covers zero, maximum, equality, counter wrap, exact half-cycle and neighboring values, degenerate ranges, two 256-by-256 high-byte grids and 32,768 deterministic pseudorandom tuples. Actual results were 706,878 true and 816,578 false.

The source and fixture received independent static review. That review itself executed no compiler, fixture or native entry. The original actual compile/native reports remain separate. All command stderr streams were empty, and all owned-child closures completed without extra termination or reap.

## Storage continuity and remaining integration

The shared workspace filled before the first native request could be written. No native process had started. The complete dedicated task was copied to a fresh temporary directory, preserving every original byte and mode; both copies were charged in the new preflight. The first and only GCC/native sequence ran from that verified copy. The empty failed request file, storage error, original compile paths and relocation receipts are retained.

The current evidence qualifies these scalar functions and their native wrappers. Live counter sampling, frequency conversion, kernel consumers, interrupt/SMP behavior and general scheduling remain separate integration work.
