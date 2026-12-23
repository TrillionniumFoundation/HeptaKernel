# Clocksource limits review design

This is a specification supplement to the untested draft, not an execution receipt.

## Arithmetic that must remain exact

1. clocksource_max_adjustment first promotes the low-u32 multiplier to u64, multiplies by 11, divides by 100, and returns u32. The maximum quotient is 472446402, so it is already representable in u32.
2. clocks_calc_max_nsecs computes the division denominator in u32: (mult + maxadj) modulo 2^32. The factor given to cyc2ns is independently (mult - maxadj) modulo 2^32. The final product wraps to u64 before both logical shifts.
3. Zero mask still goes through denominator and shift admission. Do not admit undefined source arithmetic merely because an eventual result would be zero.
4. The raw-delta threshold is the sum of three separately truncated divisions. For mask=7, it equals 4; floor(7*mask/8) would wrongly give 6.
5. The max_cycles result is the clipped division result before the 50 percent nanosecond margin; halving the cycle count would be a different interface.

## Private division invariant

The only callers supply 1 <= divisor <= 2^32-1. For each of the 64 binary digits, the old remainder satisfies 0 <= remainder < divisor. The doubled remainder plus the next bit is below 2*divisor, hence below 2^33. The optional subtraction preserves the invariant. The quotient prefix after k digits is at most 2^k-1; its final 64-bit value is representable. The loop index starts at 64 and is decremented before the checked shift, giving only shift values 63 through 0. No overflow or out-of-range shift is required to implement the division.

This invariant is a design argument. It must be checked against the actual HIA text by typed interpretation and native execution before claiming qualification.

## Required witnesses

Text mutation controls should alter each u32 mask independently; use shift admission >= versus >; omit the output shape check; fail to clamp cycles by mask; halve cycles instead of nanoseconds; omit the safety margin; combine the threshold shifts into one multiply; alter private division's subtraction comparison; drop its carried divisor; or make an output store precede admission.

Tests must preserve all sixteen output bytes on refusal, not only the first word. Public scalar results should retain raw u64 values and output records should include both max_nsecs and max_cycles. Native tests must compare complete physical roots/guards, use at least aligned and unaligned valid views, and state any optional-pointer difference from the original C function explicitly.
