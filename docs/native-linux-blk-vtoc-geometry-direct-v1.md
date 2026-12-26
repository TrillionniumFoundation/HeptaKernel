# Copied fixed-width cylinder/head geometry typed scalar providers

The old copied numeric geometry adapter is retained. Its pure common
cylinder/head arithmetic is now factored into two typed ordinary
scalar exports with u16/u8 input widths, with an additional copied
block-number input only in the second. The existing view ABI retains
all prior shape and narrow-domain checks before either typed call.
The two original pinned numeric functions and historical fixture are
unchanged. Inputs are explicit copied numbers, not physical geometry
or on-disk structures; no parsing or device access.

Two cold sets of two ELF objects compile byte-identically and link
in opposite order, with two actual typed PLT32 relocations and the
exact provider export roster. 89,443 historical original C O0/O2/UBSan
rows, Python model, exact old object and both new links are equal,
including direct scalar invocations (178,886 per link) across all
65,536 high/low head-field combinations. The historical transcript
is retained byte-for-byte. 70 shape and 10 domain no-write
refusals, missing provider and two partial-export real link failures,
two compiled wrong provider mutations, independent first-scalar
preservation when only the second is mutated, and typed mismatch
are checked.

    python tests/test_linux_blk_vtoc_geometry_direct_v1_native.py --compiler /path/compiler --original /path/originals --build /path/build

No actual record parser, device access, physical geometry or production integration.
