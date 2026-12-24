# Public bitfield KUnit ordinary numeric vectors

The exact upstream Linux `lib/tests/bitfield_kunit.c` copied numerical
constant and variable test bodies are executed under a minimal host
assertion adapter. The independent original C arm uses the original
encode/get functions, multiplier and mask, little-endian byteorder macros,
generic first-bit and hweight32 code. The HIA arm binds the previously
verified ordinary pack forward and reverse images with pure copied integer
prep/get, byteorder, hweight32 and ffs64 providers. The check-side CPU
byteorder conversions remain original C, independent of the HIA route.

Original low-32-bit hweight for every mask is retained, including the
64-bit high-only masks whose original variable test loop visits one value.
Original numeric body expressions are unchanged. No pointer replacement,
register access, device, kernel object or live field is touched; unused
original inline replacement definitions are not called or linked as runtime
entries. The original optional negative compile test is also actually
compiled, rejected before producing an executable, and never executed.
The host fixture uses only the copied numeric literal inputs, not a kernel
KUnit framework or an original compiler-folding performance proof.

Both actual HIA link orders and original C pass 116 constant and 433
variable assertions; the HIA arms have identical actual provider call
counts. Wrong endian-routing and altered expected-vector controls produce
real failures. The original mixed-sign loop warning is suppressed only
for that specific compiler warning class, not by rewriting its expression.
See the immutable source/pack locks and execution receipt; no production
or default kernel changes and no whole Linux acceptance claim.
