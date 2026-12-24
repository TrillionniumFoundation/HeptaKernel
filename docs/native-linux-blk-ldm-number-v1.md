# Synthetic copied LDM big-endian numeric field

Standalone ordinary HIA machine-code candidate for the exact pinned Linux
`ldm_get_vnum` local number decoder. No LDM database, partition table,
disk access, disk writes, mount, or parser integration occurs. Inputs are
synthetic bytes only.

ABI: input snapshot of 1..9 bytes, an unsigned one-byte width followed by
available bytes; 16-byte output (little-endian u64 value and diagnostic
observation). Original illegal widths 0 or 9..255 return 0 and produce
one diagnostic. Valid width 1..8 decodes exactly that many following
big-endian bytes and ignores any tail. The diagnostic output models count
of original error calls, not actual system logging. A valid-width
truncated snapshot or out-of-range shape is an adapter refusal (-22 as
u64) with no output write. Original C preconditions are obeyed; no
unbounded/truncated original read is attempted.

The pinned original C function is retained unchanged, with fixture
bindings for BUG and the diagnostic count. Original C O0/O2/UBSan and
independent model agree with two real native cold builds. All 256 width
markers and every single payload bit for valid widths are included; five
compiled semantic mutants and shape/truncation no-write controls are
retained.

    python tests/test_linux_blk_ldm_number_v1_native.py --compiler /path/to/compiler --original /path/to/pinned/sources --build /path/to/build

This is one synthetic field decoder, not LDM parser or full kernel
acceptance.
