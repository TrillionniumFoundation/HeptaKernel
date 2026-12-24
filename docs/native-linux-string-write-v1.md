# Bounded generic Linux memory writes in HIA, v1

This independently replayed ordinary native module implements the generic
`lib/string.c` functions `memset`, `memset16`, `memset32`, `memset64` and
`memcpy` against the original Linux v7.3.4 pin in
`compatibility/native-linux-string-v1-linux-source-lock.json`. Exact symbols,
source identity, and test observations are retained.

The adapter passes a mutable buffer and scalar value/count for each fill;
`native_linux_memcpy_v1` instead takes a mutable destination and an independent
read-only source plus byte count. For the width-specific fills, count refers
to the number of elements, not bytes. Values are truncated to their logical
element width and stored in little-endian byte order, matching the generic
x86-64 original. Before any output write, count must fit the width-specific cap
(65536 total bytes) and all relevant captured extents. The cap is checked
before multiplication. Success returns 0, the offset of the destination
returned by the original C function; malformed capture returns
0x8000000000000000 without modifying the destination. Count zero neither
reads nor writes, including at inaccessible page addresses.

The ordinary HIA disjoint borrow contract requires the entire live mutable
view to be disjoint from the read view. Callers must uphold this precondition.
No raw pointer is returned, no overlapping copy is admitted, and this is not
a replacement for `memmove`. The C references use properly aligned
width-specific destinations. HIA bytewise stores may accept some unaligned
captured views; equivalence is claimed only for the C-valid shared domain.

Replay:

```sh
python3 -B tests/linux_string_write_native_v1.py --compiler /path/to/compiler-rebuilt-2 --report /path/to/report-write.json
```

The independent model constructs exact output bytes, including the untouched
suffix, and compares the actual machine-code result and the two O0/O2
compilations of the extracted exact original C definitions. The harness
checks duplicate native code generation, exported ABI, lack of undefined
symbols/relocations/dependencies, guard pages, canary prefix/suffix,
read-only input, invalid extent/overflow/cap behavior before mutation and
zero-length no-touch. Its negative control runs a separately compiled HIA
mutant that writes the low byte repeatedly rather than the specified
multi-byte value, and independently checks the original output.

Actual production kernel call sites, architecture assembly variants,
FORTIFY, complete memory/string family, performance and full Linux
acceptance stay HOLD.
