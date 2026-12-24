# Original public GENMASK/BIT numeric tests

Exact Linux public `lib/tests/test_bits.c` type assertions and numerical
test bodies are pinned. The original C fixture uses original locked macro
excerpts and raw UAPI GENMASK definitions. Both qualified ordinary
capacity-32 HIA graph link orders execute the five runtime numerical
mask test bodies, including explicit 128-bit low/high values reconstructed
from two native scalar calls. The original GENMASK_INPUT_CHECK body is
also compiled/executed in all arms, but its eleven assertions are C-only
compile-expression checks, **not** evidence of native dynamic mask execution.
The fourteen original C static type assertions are actually compiled;
they are not represented as native C ABI type proof.

All three arms pass 44 assertions (33 numerical masks, 11 original C-only
input checks). Each HIA arm actually calls 19 ordinary-width and 28 half-word
128-bit native entries. The wrong upper-half integration route fails 12
assertions; one altered original expectation fails exactly one. The original
optional invalid macro compilation is actually rejected and never executed.
The earlier host warning failure from the original unknown unsigned
parameter comparison is retained; only -Wtype-limits is suppressed,
while original macro error/shift checks remain active.

This is a host LP64 copied scalar test, not a kernel KUnit boot, live bitmap,
production integration or whole-kernel acceptance. The existing
ordinary-pack binary lock is checked before loading any native image.
