# Shared ordinary typed copied mean arithmetic

The previously verified independent copied statistic adapters
(ordinary block statistic and copied latency-union statistic) both
evaluate the same original mean calculation. This candidate factors
only that arithmetic into a single typed ordinary provider.
Its arguments are copied old mean, copied source batch, u32 old count
and already-computed u32 total count. It preserves old mean when
the total does not increase (including wrapped zero) and otherwise
uses original modulo-u64 multiplication/addition and ordinary
canonical div_u64. The two original adapter guards and all other
copied field projections are preserved. There is no actual
statistic sample/state, per-CPU access, timing, or control.

Four objects (two new ordinary callers, shared typed mean, canonical
#442 division provider) reproduce exact cold object bytes and link
in opposite order with three actual PLT32 relocations. Both old
caller objects, prior source locks and historical transcript hashes
are retained. The 31,731 and 16,576 historical original C rows
(O0/O2 and O0/O2/UBSan respectively), independent models, exact
previous objects with unchanged division provider and both new
links agree. Direct copied mean calls add 22,789 checks per link,
including 10,659 no-increase/zero guard bypasses.

Two missing-provider actual links fail. Mutating either the shared
typed mean arithmetic or the canonical division provider is exposed
by both callers; their nonmean routes and wrapped-count guard
bypasses remain independent. Twenty no-write adapter refusals and
two typed mismatch refusals retain original shape constraints.

    python tests/test_linux_blk_stat_mean_shared_v1_native.py --compiler /path/compiler --original /path/upstream --build /path/build --div-provider /path/linux_div_u64_scalar_v1.hepta

No live stats, queue, timing, device or production integration.
