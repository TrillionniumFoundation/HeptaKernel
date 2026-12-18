# Linux generic integer hash source checkpoint

This checkpoint freezes the three scalar HIA exports, the complete pinned Linux header and retained reference bodies, the ABI, source argument and full 992-byte metadata expectation. No candidate has been compiled or executed.

The checked 64-bit export covers widths 1..64 and preserves the pinned generic LP64 function's u32 return after the wrapped multiplication and shift. Both checked exports return 4294967296 for an invalid u32 bit count before shifting. The raw 32-bit mix is pure; the checked exports retain the static checked-shift trap effect.

The metadata is a source prediction. Its complete bytes were independently reconstructed from the established 5Q + 16Q + 128-byte name + 3Q canonical record layout. Names begin at absolute offsets 200, 520 and 840. No object or text identity is fabricated.

A separate finite fixture and bounded two-compile request will follow. This checkpoint gives no native, architecture-override, pointer-helper, ILP32 or whole-kernel qualification. All candidate execution remains pending.
