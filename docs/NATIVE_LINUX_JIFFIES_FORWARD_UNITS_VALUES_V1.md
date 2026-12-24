# Copied forward unit conversions (experimental only)

Four x86-64 HIA exports convert an explicit copied unsigned long bit pattern
to the original low-32-bit millisecond/microsecond result in six synthetic
HZ profiles (100, 250, 300, 1000, 1024, 2000), with explicit 32/64-bit source
width. Mode 0 reports supported profile; mode 1 reports the value; unsupported
profile or mode returns 0. This is neither a live timer nor inverse timeout
conversion, and does not read system configuration or state. The original
unsigned-width wrap, reciprocal branch and rational rounding are retained,
not replaced with an unbounded ideal conversion.

Exact original excerpts are locked. The original bc integer constant formulas
are mechanically translated and independently checked using exact integer
arithmetic; GNU bc was not available/executed. The actual original C expressions
are compiled for each synthetic profile, LP64 and true i386 under pinned QEMU.
The i386 original is not native i386 HIA. The separate #442 division provider
is reused with exact object identity. See the receipt for actual counts,
machine identities, typed linkage, mutations, protected 16KiB host stack and
conservative bounds. No production or kernel caller acceptance is claimed.

Reproduce with `python3 tests/linux_jiffies_forward_units_values_v1_run.py`
and the pinned compiler, upstream-source directory, QEMU and new output
directory arguments shown by --help; the source lock specifies identities.
