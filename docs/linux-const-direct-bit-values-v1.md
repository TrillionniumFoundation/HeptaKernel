# Direct UAPI constant-bit macro qualification (zero new HIA exports)

The fixed Linux original `include/uapi/linux/const.h` is whole Git blob `565f309b9df8b158b8c5f91ccec25b55e957480d` at `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. Actual C fixtures include the whole header, not reconstructed definitions.

The existing #434 exact scalar interval and 128-bit two-half interval providers are reused for single-point values (high == low). Both distinct source objects retain their previously qualified SHA-256, and reverse/forward cold builds link in one canonical order with no unresolved or duplicate symbol. This is a zero-export qualification: no HIA source duplication, no change to the existing 173-member #441 aggregate.

Actual direct macro C type assertions and all defined exponents:
- LP64: `_BITUL` unsigned long (64), `_BITULL` unsigned long long (64), `_BIT128` unsigned __int128 (128): 256 operands.
- Actual i386 ILP32 C under the fixed QEMU user executor: `_BITUL` unsigned long (32), `_BITULL` unsigned long long (64): 96 operands. The original toolchain does not support `__int128`; an independent real C compile using `_BIT128` fails, not an inferred numeric result.
- Each ABI's O0/O2 original C positive runs and deliberately wrong expected result exit controls complete. Ten constant negative/one-past shifts are rejected by actual warning-as-error compilation; the unsupported i386 128-bit compile is separately rejected. No invalid C expression is executed. The existing HIA adapter's independently defined invalid-domain zero result is checked on 24 actual calls, not attributed to C semantics.

Two independent cold stages yield identical receipts. Wrong pinned header, source and compiler each separately reject. Only anonymous integer exponents and bit values are observed: no real address, system or kernel state, object interpretation, permission or device operation. Full physical target HIA remains unverified.

Replay:
```
python3 -B tests/test_linux_const_direct_bit_values_v1.py \
 --header /path/to/pinned/linux/include/uapi/linux/const.h \
 --interval /path/to/pinned/434/src/linux_mask_interval_values_v1.hepta \
 --interval128 /path/to/pinned/434/src/linux_mask_interval128_values_v1.hepta \
 --compiler /path/to/pinned/disjoint/compiler \
 --qemu-i386 /path/to/pinned/qemu-i386 --build /path/to/new/replay
```
See the source lock and local receipt in `compatibility/`. The archive is the actual generated C fixtures and artifacts, not a new runtime lane.
