# Ordinary string_get_size candidate v1

The candidate generalizes neither logging nor snprintf. It formats only
the exact ordinary Linux string_get_size u64 size/block-size units contract
from the pinned Linux v7.3.4 source. The input flags retain the original
decimal/binary mode, space and byte-suffix semantics, including rounding
carry without changing the chosen suffix index. Its ordinary bounded
output view represents the original nonnegative int length (0..65536);
the original int function returns the full would-be formatted length; the native
adapter preserves it and uses a separate malformed-extent sentinel. On zero length it performs no write. Every nonzero length
has an exact NUL-terminated truncated prefix; bytes beyond it are preserved.
The candidate uses native 64-bit integer division and deterministic
byte formatting with no host formatter dependency.

The exact original C function and header enum, with ordinary arithmetic
and snprintf shims, are compared at -O0/-O2 alongside an independent
integer/string model. The 42,138 valid guarded rows yield 84,276 original
C comparisons, including 7,045 truncations, 955 zero extents, 4,896
unknown-unit rows, powers, rounding transitions, u64 extreme block sizes
and fixed-seed inputs. A malformed output extent refuses unchanged.
A separately compiled wrong rounding threshold is rejected. Two independent
native compilations match bytewise and the linked object has no relocations.

Replay:
```sh
python3 -B tests/linux_string_get_size_native_v1.py --compiler /path/to/compiler-rebuilt-2 --report /path/to/report.json
```

This adds one ordinary native export beyond the historical v3 75-export
graph. The older graph and coverage manifest describe their exact historical
selection and are not retroactively edited. Production kernel formatting,
architecture-specific integration and complete Linux acceptance remain HOLD.
