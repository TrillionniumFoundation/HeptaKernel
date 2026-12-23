# Clocksource supplied-value limits draft

DRAFT_UNTESTED. This draft implements three numerical operations from Linux kernel/time/clocksource.c at 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. No project source interpreter, compiler, gate or native caller has executed these new files.

## Interface

- native_linux_clocksource_max_adjustment_v1(raw_mult:u64) -> u64 computes floor(low32(raw_mult) * 11 / 100), matching clocksource_max_adjustment's promoted u64 numerator.
- native_linux_clocksource_max_raw_delta_v1(mask:u64) -> u64 computes (mask >> 1) + (mask >> 2) + (mask >> 3), preserving separate truncations in clocksource_update_max_deferment.
- native_linux_clocks_max_nsecs_v1(raw_mult:u64,raw_shift:u64,raw_maxadj:u64,mask:u64,output:mutbuf) -> u64 has exactly six flattened ABI words. It writes max_nsecs followed by max_cycles as two little-endian u64 values to an exact 16-byte output on success and returns zero.

The third entry checks output shape first, normalizes the three u32 arguments, refuses shift >= 64 and a zero normalized divisor with raw-u64 EINVAL and no output writes, then implements clocks_calc_max_nsecs. The Linux source has no defined result for division by zero or an out-of-range right shift; the explicit failure result is the HIA adapter boundary. Both mult + maxadj and mult - maxadj have u32 wrap before their later use. The product passed into the shift has u64 wrap. The final safety margin is a separate one-bit right shift.

All original masks and unsigned parameter combinations in the defined arithmetic domain remain supported. No mask-contiguity or maxadj <= mult assumption is added. The max_raw_delta expression cannot be replaced by floor(7 * mask / 8); the original separate shifts matter for small and odd values.

The private 64-round division helper carries the u32 nonzero divisor through every loop edge. It is the current unqualified mult/shift draft helper with only the private function name changed, derived from the established ktime unit long-division routine. This draft makes no new division validation claim; semantic interpretation, independent literals, mutations, compiler acceptance and native calls must qualify it.

Caller-owned supplied values and an exclusive resident output are the entire interface. This does not access hardware or mutate a clocksource object. Lock/ABI/author and source/native qualification remain unfinished.
