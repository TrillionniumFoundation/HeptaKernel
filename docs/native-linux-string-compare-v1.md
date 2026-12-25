# Composed generic Linux strcmp and strcasecmp

The ordinary HIA exports `native_linux_strcmp_v1(readbuf,readbuf)` and
`native_linux_strcasecmp_v1(readbuf,readbuf)` reuse the previously qualified
native HIA providers `native_linux_strlen_v1`, `native_linux_strncmp_v1`
and `native_linux_strncasecmp_v1`. All captured C strings must terminate
within their first 65536 bytes; malformed captures return
0x8000000000000000, even when an unchecked original C comparison might
have returned early. No borrowed pointer is retained or returned.

For valid strings, strcmp compares the unsigned bytes up through the
shorter string's terminating NUL and returns exactly -1, 0, or +1.
strcasecmp compares the prefix before the first NUL using the already
qualified native bounded case-insensitive comparison. If that prefix
compares equal, it separately folds the two terminating-position bytes
using the exact Linux ctype rule and subtracts them. In contrast, the
original strncasecmp uses the **raw** byte difference at a NUL mismatch.
This distinction is necessary for exact generic Linux behavior, e.g.,
strcasecmp("", "A") returns -97, not -65.

The source and object hashes of both existing HIA provider modules are
pinned. The caller has verified imports and exactly four PLT32 relocations
(two strlen calls, one strncmp call, and one strncasecmp call).
The ordinary symbolic static link resolves all four; final image has no
unresolved symbol, external dependency or remaining relocation. Missing
either provider must fail linking. The unchanged caller is also linked
with an independently compiled incorrect casefold provider, proving the
call chain uses that provider. A separately compiled incorrect caller
using raw rather than folded terminator bytes must fail the original
strcasecmp-specific result.

The test compiles the original exact Linux strcmp/strcasecmp definitions
against the pinned Linux ctype header and table at O0/O2 with signed and
unsigned char. A separate Python byte/Latin-1 model, every ordered byte
pair, longer guard-backed and randomized strings, cap and missing-NUL
refusals are checked. Native builds are repeated byte-identically.

```sh
python3 -B tests/linux_string_compare_native_v1.py --compiler /path/to/compiler-rebuilt-2 --report /path/to/report-compare.json
```

Production kernel linker and call sites, architecture overrides, FORTIFY,
performance, and complete Linux acceptance remain HOLD.
