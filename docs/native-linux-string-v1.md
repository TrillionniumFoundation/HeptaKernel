# Native generic Linux string primitives, v1

The HIA component implements four bounded ordinary read-only primitives against
the exact Linux v7.3.4 generic `lib/string.c` source. It does not replace Linux's
architecture-selected kernel exports, assembly, FORTIFY, or runtime call sites.
It admits ordinary native x86-64 borrowed views and returns scalar values; no
borrowed pointer escapes.

| Export | Logical parameters | Result |
|---|---|---|
| native_linux_strnlen_v1 | readbuf, count:u64 | length up to count |
| native_linux_memchr_v1 | readbuf, character:u64, count:u64 | first matching byte offset, UINT64_MAX if absent |
| native_linux_memchr_inv_v1 | readbuf, character:u64, count:u64 | first nonmatching byte offset, UINT64_MAX if absent |
| native_linux_memcmp_v1 | readbuf, readbuf, count:u64 | exact first unsigned byte difference, sign represented in u64 two's complement |

The character is truncated to its low byte as in the original C functions.
Bounds are checked before dereferencing either input: the requested count
must not exceed 65536 or the extent of any relevant read view. Invalid captures
return 0x8000000000000000 without performing a load; this status is an adapter
contract, not an additional error defined by the original C API. Count zero
returns the ordinary C result without loading a byte, including when a pointer
addresses an inaccessible page. A captured view can contain bytes beyond count;
no semantic inspection beyond count is performed.

Compile and run using the existing pinned ordinary disjoint HIA compiler:

```sh
python3 -B tests/linux_string_native_v1.py --compiler /path/to/compiler-rebuilt-2 --report /path/to/report.json
```

The test extracts exact function definitions from the retained, hash-checked
upstream source. The reference shim renames exports to prevent libc
interposition, defines the original Linux scalar types, and supplies an
unaligned load using compiler memcpy; the generic C implementation is compiled
with builtin substitution disabled under O0, O2, and O2 with the 64-bit fast
multiplier and efficient-unaligned variants selected. No text of the extracted
definitions is replaced. An independent Python oracle compares exact return
values. Native ELF ABI, all four exports, dependency/relocation absence,
two byte-identical code-generation attempts, read-only input/canary guards,
inaccessible-page refusals, read-only overlap, and a compiled wrong-algorithm
negative control are checked. The report records observed counts and hashes.

The production callers, full architecture variants (including 32-bit),
performance qualification, privileged kernel integration, complete source
family, and all-Linux acceptance remain unverified/HOLD.
