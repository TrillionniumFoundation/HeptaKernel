# Anonymous supplied-byte population — packed tail reduction

Only historically approved supplied anonymous byte values, no actual
kernel memory, memory address input, permission, system or device.
The initial length cap4096, error value and checked full 8-byte
processing are unchanged. Every original tail byte is independently
loaded in the same order, with the same preceding tail bound test.
Only its pure population reduction changes: the 1..7 byte tail is
packed left-to-right into a zero-initialized u64, then its exact
existing canonical typed hweight64 provider runs once. Empty tail
still makes no call. Packed tail <=56 bits, each byte occupies disjoint
bits, so the total population is exactly the sum of individual byte
populations, independent of byte order and upper zero padding.
No byte load or range check is elided. The previous hweight8 call is
replaced only as arithmetic; the original provider source/object is
unchanged.

Two cold complete caller+provider graphs, normal/reverse link, pass
the unchanged strict decoder before any actual calls. Existing raw3376
/ engineering14248; new raw3648 / engineering15064. All 6,881 original
defined rows and historical output digest reproduced, 6,144 nonempty
tails checked for mathematical bit-count equivalence; 13,762 new and
6,881 old native comparisons; 41,286 actual original C rows in six
LP64/true i386 O0/O2/UBSan profiles. Original alignment prefix/middle/
tail classes preserved. Six invalid lengths refuse without access,
two null empty controls, missing-provider rejection, three compiled
negative mutants that independently pass strict before execution.
Four old/new real 16KiB host stack guards, 4KiB live reserve and
synthetic read-only 4KiB input end views, 29 calls and two stack/two
input/one read-only-write fault checks per image, all PASS.

Full 6,881-row same caller cost, 16 fresh ABBA/BAAB processes with
330,288 checked calls. Old/new paired hot medians 6,953.72/6,835.42
ns/call, only about 1.02x in this pairing; cold first pass was worse
and across pairings variation is material. No robust speedup or
performance promotion claim. Original C/new hot medians
665.60/8118.19 ns/call (about 12.20x slower). Actual original C timing
is LP64; actual i386 correctness is separate. Active cap/preflight
retained in HIA, original C assumes legal domain. First pass fresh
process, not a physical cache flush.

No actual system memory operation or production adoption.
