# Source arithmetic for the Linux time64_to_tm HIA port

Status: source arithmetic review. This note describes the integer transformation and defined field writes before the first source tests or native execution.

The original function is [kernel/time/timeconv.c at the pinned Linux commit](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/time/timeconv.c). Its complete upstream blob is `59b922c826e77126c7e1d36c5d1beee2c5ec3b92` (4,629 bytes). Root independently fetched that blob and matched all 2,892 bytes of the function body to the retained C translation unit; the body SHA256 is `2a6bcb50f8a27cafef3e65adc706d3fe3b657883108a445d2a7d5c1510e5cfee`.

The reviewed HIA source is `b99aa49005019bd34ffe2c57f9df9193e15fd8a5`; the C translation unit is `38be296420f484b63147836155d803552603a697`; the ABI descriptor is `05e364bbfa508f676c5a404f963ea48d9e16a41c`. These object identities bind this review to the prepared sources.

## Signed seconds and offset normalization

Let \(Q=2^{64}\), \(D=86400\), \(s\in[-2^{63},2^{63}-1]\), and \(o\in[-2^{31},2^{31}-1]\). The raw seconds word denotes \(s\) in two's complement; only the low 32 offset bits select \(o\). The original C division is defined throughout this domain because the divisor is the positive constant \(D\).

Write \(q=\operatorname{trunc}(s/D)\) and \(r=s-qD\). Then \(-D<r<D\). The C loops normalize \(r+o\) by whole days. Their result is therefore
\[
d=q+\left\lfloor\frac{r+o}{D}\right\rfloor,\qquad
w=r+o-D\left\lfloor\frac{r+o}{D}\right\rfloor,\qquad 0\le w<D.
\]

The HIA helper first divides the unsigned magnitude of the seconds word. Unsigned subtraction from zero represents the magnitude of INT64_MIN without a signed negation. It restores the signs of the quotient and remainder, sign-extends the selected low 32 offset bits, and divides the magnitude of the adjusted remainder. A negative adjustment subtracts one additional day exactly when its remainder is nonzero. This is the floor correction in the equation above.

The adjusted remainder before normalization lies between -2,147,570,047 and 2,147,570,046, so its signed interpretation never overflows 64 bits. The exact normalized-day interval over both complete input domains is [-106751991192156, 106751991192155].

After computing \(d\), the HIA main function obtains
\[
((s\bmod Q)+(o\bmod Q)-D(d\bmod Q))\bmod Q.
\]
This is congruent to \(s+o-Dd=w\). Since \(0\le w<D<Q\), its unsigned word is exactly \(w\). No intermediate wrapped seconds word is used as a signed calendar time. This also covers seconds and offsets whose mathematical sum falls outside signed64.

## The private unsigned divider

The only divisors supplied to the private restoring divider are 7, 60, 2,141, 3,600, 86,400, 146,097 and 2,939,745. All are positive. After each consumed numerator bit, the invariant is prefix = quotient × divisor + remainder, with 0 ≤ remainder < divisor.

Appending one bit changes the tentative remainder to twice the previous remainder plus that bit. A single conditional subtraction restores the invariant. That tentative value is at most 5,879,489, so the small-remainder shift cannot overflow u64. The quotient after i bits is at most 2^i−1. The loop consumes exactly 64 bits; the numerator shift count ranges from 63 to 0. The returned quotient is consequently the exact unsigned floor quotient for every numerator used by the port.

## Computational-calendar arithmetic

The C constant B = 2,305,843,009,213,814,918 equals 2^61 + 120,966. Across the normalized-day interval, B+d lies between 2305736257222622762 and 2305949761205007073. Thus 4(B+d)+3 lies between 9222945028890491051 and 9223799044820028295, strictly within u64. The HIA wrapping operations reproduce the C unsigned operations without losing a high bit in this domain.

The remainder after division by 146,097 is at most 146,096. The day of century is therefore at most 36,524, and four times that value plus three is at most 146,099. Multiplication by 2,939,745 is at most 429493804755, giving a high-32-bit year of century at most 99. The low-32-bit division followed by division by four gives a day of year at most 365.

The month numerator is at most 913842, within u32. The HIA source explicitly selects the same low 32 bits, high 16 bits and low 16 bits as the original. Its century-versus-year leap branch uses the same zero test, with bit-and-three equal to unsigned remainder modulo four. The January/February branch applies the same year increment, month subtraction and day-of-year adjustment.

The century quotient and its multiplication by 100 stay below 2^54. After subtraction of the epoch constant and 1900, the mathematical year remains representable as signed64. The unsigned subtraction and final little-endian 64-bit store retain the original GNU LP64 two's-complement long representation, including years beyond signed32.

## Weekday and object writes

Adding four to the normalized day cannot overflow signed64. The HIA weekday helper divides its magnitude by seven; for a negative value it returns zero for an exact multiple and otherwise seven minus the unsigned residual. This equals the original signed remainder followed by the conditional addition of seven.

The output length check precedes every field write in control-flow order. Admitted captures are at least 40 bytes and at most INT64_MAX bytes. The byte stores cover [0,20) and [24,40): sec, min, hour, month-day and month use 32-bit fields, year uses all eight bytes at offset 24, and weekday/year-day use the final two 32-bit fields. No HIA store touches bytes 20–23 or any byte after offset 39; the port performs no buffer reads.

Padding retention is a property of the HIA implementation. The native campaign must independently record the selected original-C build's actual complete output bytes. This source note does not claim that every conforming C compiler is required to retain structure padding.

## Qualification boundary

This argument establishes correspondence of the inspected source arithmetic and field layout. The complete source manifest and provenance closure, first source tests, native compiler output, actual original-C output, protected-memory checks and saved-record validation remain separate evidence. It provides no hardware clock, RTC, syscall, scheduler, SMP or default-kernel integration claim.
