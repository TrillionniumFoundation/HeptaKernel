# Linux fixed-point integer logarithms: ordinary HIA candidate

The original lib/math/int_log.c (LGPL-2.1-or-later) by Christoph Pfister and include/linux/int_log.h are locked to Linux v7.3.4 at 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d and retained verbatim. The HIA translation and authoring script implement the original exact 256 entry table, balanced constant lookup tree, leading-bit normalization, 16-bit wrap correction for the final table entry, and Q24 interpolation and log10 coefficient. The lookup tree packs four 16-bit values into each of 64 constants and uses six balanced comparisons to select a group.

The two scalar symbols preserve original numerical return values for the full unsigned 32-bit input type. Mathematically, log(0) is undefined; original C returns 0 and emits WARN_ON. Ordinary HIA scalar symbols return 0 but do not issue kernel warnings. The separate guarded buffer adapter records the original warning count for one call to each original function (2 at zero, 0 elsewhere). It does not claim to reproduce kernel warning side effects. Invalid lengths or an encoded value above UINT32_MAX are rejected without changing output.

Re-run with the pinned ordinary HIA compiler (SHA-256 f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07):

    python3 tests/test_linux_int_log_v1_native.py --compiler /path/to/compiler --build /path/to/scratch

The test checks all 256 independently computed Decimal (80 digit precision) rounded log entries, verifies the generated HIA source reproduces byte for byte, compiles two identical HIA ELFs, and compares the actual scalar and buffer outputs to the full original C GCC -O0, -O2 and -O2+UBSan with a warning-count shim. It checks all 16-bit values, each normalized table breakpoint and adjacent/midpoint values across exponent widths, decimal powers, and seeded full-width random inputs. Four compiled mutants cover wrong lookup table value, interpolation shift, log10 coefficient, and warning count. Source and output buffers are guarded. Scope: ordinary x86-64 userspace numerical candidate only, no production Linux call-site adoption or kernel boot validation.
