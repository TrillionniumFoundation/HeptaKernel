# Copied numeric depth calculator

Standalone ordinary HIA candidate for the return value and copied
`max_depth` result of pinned Linux `rq_depth_calc_max_depth`. It
does not modify any real queue depth, perform throttling, operate a
scheduler, send I/O or configure a device. The C fixture runs the original
calculator on a local copied struct only; scaling state transitions
and all live control paths are excluded.

ABI: 24 little-endian bytes, zero-extended u32 queue and default depth,
zero-extended signed-32 step bits; 16-byte output is zero-extended
u32 numeric max and Boolean return. A separate adapter -22 status with
no write covers wrong widths/shape and original undefined shift values:
when copied queue depth is not1 and step<-31, original -step or left
shift would be undefined. Queue depth1 bypasses these expressions exactly
as original, including INT_MIN. No original undefined-domain execution.

For other inputs, the original positive step caps the right shift at31,
negative safe step scales the u32 depth with wrap and compares to
(3*queue_depth) wrapped in u32 before division by4. The original strict
cap comparison determines its return. Arbitrary copied integer values,
including zero/potentially invalid configuration, are numerical test
cases rather than valid live settings. The C fixture retains exact struct
and source value macros/functions; host compile-only assertions are
fixture bindings.

    python tests/test_linux_blk_depth_values_v1_native.py --compiler /path/to/compiler --original /path/to/pinned/sources --build /path/to/build

Original C O0/O2/UBSan, independent arithmetic, two actual cold native
objects, five compiled semantic mutations, and shape/domain/undefined
shift no-write controls are retained. No real queue depth configuration
or whole-kernel acceptance is claimed.
