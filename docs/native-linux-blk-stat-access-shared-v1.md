# Shared ordinary copied statistic access and mean arithmetic

The two earlier copied-statistic shared-mean adapters remain unchanged.
These new variants remove their duplicate local little-endian word read
and write loops, importing the exact canonical #438 LE64 getter/putter.
The previously qualified #440 shared mean scalar and #442 canonical
division provider are unchanged, and all existing view shape, u32
domain, count-wrap bypass and statistic arithmetic guards remain.

The typed getter's scalar high-bit sentinel cannot be an error in
these accepted views: input extent is checked exactly first, each read
is an eight-byte fixed offset inside that extent, and output extents
cover all five fixed writes. The underlying 64-bit value, including
the legitimate 2^63 bit pattern, is therefore retained. Shape
rejection occurs before any accessor. None of these copied views
refer to live statistic state or actual device access.

Five exact ordinary ELF objects (two callers, shared mean scalar,
canonical division and canonical unaligned accessor) reproduce
identical cold sets and link in opposite order, with 35 caller
relocations and one shared-provider relocation (36 actual PLT32).
Both 31,731 and 16,576 original historical corpora compare exact
original C profiles, independent model, previous exact shared-mean
caller images, and both new native links; both original source lock
and transcript digests are unchanged. 2,475 rows contain the valid
high-bit value. 22,789 direct mean scalar checks per link, including
10,659 no-increase guards, remain equal. Three actual missing-provider
links fail; two compiled wrong shared/math provider and two wrong
accessor mutations hit both consumers with unchanged guard bypasses.
Twenty no-write refusals and two typed mismatches are retained.

    python tests/test_linux_blk_stat_access_shared_v1_native.py --compiler /path/compiler --original /path/upstream --build /path/build --div-provider /path/linux_div_u64_scalar_v1.hepta --unaligned-provider /path/linux_unaligned_fixed_v1.hepta

No actual counters, state, timers, control, devices or production
integration.
