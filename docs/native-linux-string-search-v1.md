# Native generic Linux bounded character search and comparison

The X86-64 ordinary HIA module implements four exact generic
Linux v7.3.4 `lib/string.c` semantics:

| HIA export | Logical parameters | Result |
|---|---|---|
| native_linux_strnchr_v1 | readbuf, count:u64, character:u64 | first matching offset before or at NUL; UINT64_MAX if absent |
| native_linux_strnchrnul_v1 | readbuf, count:u64, character:u64 | first matching or NUL offset, or count if range exhausted |
| native_linux_strncmp_v1 | readbuf, readbuf, count:u64 | exact -1, 0, +1, represented in u64 |
| native_linux_strncasecmp_v1 | readbuf, readbuf, count:u64 | exact first comparison-byte difference, represented in u64 |

The character argument is truncated to its low byte. Both compare operations
terminate at a NUL, not merely the count. The case-insensitive comparison
matches the **Linux** ctype table, including ASCII and Latin-1 uppercase
ranges and the multiplication-sign gap. Importantly, when either byte is
NUL the original returns an *unfolded* byte difference. No locale or libc
case-conversion is used by HIA.

The captured ordinary read-only views must encompass all requested count
bytes and the count must not exceed 65536. Invalid captures return
0x8000000000000000 before dereferencing a view. Empty ranges preserve original
zero-count returns and do not access input memory. This is a checked bounded
adapter contract; it intentionally does not accept truncated captures that
would happen to stop at an early NUL in the original unchecked C interface.
Offsets do not expose or retain borrowed pointers.

The source lock retains exact Linux `lib/string.c`, `include/linux/ctype.h`
and `lib/ctype.c` identities. The original C references are unchanged extracted
function definitions with renamed exports, actual original ctype table and
header, and minimal export/compiler annotation shims. Three builds run
(O0 signed-char, O2 signed-char, O2 unsigned-char). The independent model uses
Latin-1 character lowercasing, exact comparison rules, and explicit NUL
handling. All 65,536 ordered byte pairs are tested per export, including raw
NUL mismatches, high bytes, and the casefold gaps; longer guarded rows,
malformed captures and an actual compiled case-folding mutant are also tested.

```sh
python3 -B tests/linux_string_search_native_v1.py --compiler /path/to/compiler-rebuilt-2 --report /path/to/report-search.json
```

Ordinary native object exports, ABI, absence of relocations/imports/dependencies,
two byte-identical builds, read-only guarded views, canaries, invalid and
zero-extent inaccessible ranges are tested. Production call-site integration,
architecture variants, performance, and full Linux acceptance remain HOLD.
