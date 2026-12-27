# Twenty-one-object ordinary math alternate v8

The v7 original archive remains unchanged. Only one additional ordinary
numeric module is substituted, reusing 71 exact original objects with
221 unchanged external signatures, 238 typed edges and 537 real PLT32
sites. The alias takes only supplied integers, never a device or I/O.
For LP64 the fixed numerator kind is unsigned 64-bit; after original
kind normalization, the denominator has the same unsigned common type.
Its original negative-documentary flag and zero-divisor flag are
computed independently. The numerator is the original unsigned wrap
(n+d-1). For the forced32 branch the denominator is its original low
32 bits while numerator wrapping retains the full normalized value.
The original distinct truncation and zero flags are preserved for
rounding and quotient/remainder aliases. All invalid kinds/profiles and
zero denominators are refused, and canonical arithmetic imports remain.

Original 7624-row transcript equals ed034b402b12697eee0eeadf75ab0f6be5b8885d4139edb75ab2925679a9331c,
with old native, new forward/reverse native, independent Python, all
original C O0/O2/strict UBSan branches and 1218 genuine i386 vectors.
Three compiled semantic mutants and five missing-provider controls
were detected. Original zero-divisor UBSan controls remain failures.
The 2072 actual width-specific divergent numerical outcomes are retained.
Actual external C ABI all 221 unchanged imports replay in both orders.

Five new ordinary scalar planning bounds (raw/conservative bytes):
round flags 2320/11080, round value 2352/11176, div flags 1936/9928,
quotient and remainder each 2032/10216. The original formula
3*(raw+8)+4096 <= 16384 is unchanged. Math-only HOLD count falls from
35 to 30. No claim of kernel stack operation or production replacement;
independent combined scalar C guard/stack evaluation is separate.
