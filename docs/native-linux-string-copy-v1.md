# Ordinary native linked Linux strcpy and stpcpy

The checked HIA adapters `native_linux_strcpy_v1(mutbuf,readbuf)` and
`native_linux_stpcpy_v1(mutbuf,readbuf)` compose the previously qualified
native `native_linux_strlen_v1` and `native_linux_memcpy_v1` functions
using two actual native imports and relocations. The source must include
its terminating NUL within the first 65536 captured bytes. The destination
must hold that exact prefix including the terminator. The disjoint borrowed
view contract requires that the entire mutable destination and live
read-only source be disjoint. No overlapping or I/O-memory copy is claimed.

Original strcpy returns the destination base, represented by offset 0;
original stpcpy returns the address of the copied NUL, represented as its
destination offset. Both preserve all destination bytes after the copied
NUL. Malformed source or insufficient destination returns
0x8000000000000000 before any destination mutation, a checked adapter
contract not found in the original unchecked C copy functions.

The exact original Linux v7.3.4 C definitions are extracted and compiled
at O0/O2; the independent Python model compares complete destination
and scalar return values. Both native provider source and object hashes
are pinned to earlier qualified objects. The caller's import ABI and two
PLT32 relocations are checked before ordinary static symbolic linking;
the final linked object has no remaining relocation, unresolved symbol
or external dependency. Either missing provider fails link. The unchanged
caller is also linked against a separately compiled wrong memcpy provider
which skips copying: stpcpy still returns an offset, but exact destination
comparison detects its wrong output.

```sh
python3 -B tests/linux_string_copy_native_v1.py --compiler /path/to/compiler-rebuilt-2 --report /path/to/report-copy.json
```

Guard pages and exact untouched canaries cover every byte value, empty,
one-byte, longer, random and cap-edge strings, suffix after the NUL,
destination capacity and invalid source. Duplicate native compilations are
byte-identical. Production kernel call sites/linker, architecture-specific
overrides, FORTIFY, performance and complete Linux acceptance remain HOLD.
