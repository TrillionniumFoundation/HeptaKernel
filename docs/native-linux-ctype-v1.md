# Ordinary native Linux ctype table and scalar helpers

The pinned Linux v7.3.4 `lib/ctype.c` exports the immutable 256-byte
`_ctype` data table rather than function symbols. The HIA module's
`native_linux_ctype_mask_v1(raw:u64)` is an ordinary scalar accessor
which reproduces the original low-byte indexed table value. The deterministic
source author extracts the exact locked Linux macro bit definitions and
table bytes into 32 packed words and a native HIA selection tree. It emits
HIA source only; the existing native compiler produces and executes the
machine object. No runtime Python or libc table lookup is used by HIA.

The module provides 17 additional scalar helper profiles for the original
ctype header operations: alnum, alpha, cntrl, graph, lower, print, punct,
space, upper, xdigit, ascii, toascii, digit, odigit, tolower, toupper,
and _tolower's low-byte projection (named tolower_fast_byte).
Classification returns normalized 0/1. The ordinary int input profile
preserves original low-byte conversion for table-indexed operations;
isdigit uses the low 32-bit int representation instead, matching the
original built-in/fallback range check. Case helpers preserve byte
arithmetic, including the original Latin-1 table's non-language-aware
mappings. _tolower's result is projected to its unsigned byte rather than
claiming a C signed-char ABI return.

The test checks exact source regeneration, all 256 actual original table
bytes read from the O0/O2 native C shared objects, the source-derived data
digest and all native helper results. Original header macro/function
wrappers execute with signed and unsigned char builds. Every byte,
multiple higher raw-bit projections, deterministic wide int inputs and
edge values are compared with the exact original C wrappers and independent
scalar/data oracle. An actual separately compiled changed packed table
clears the uppercase bit for 'A'; accessor, classification and lowercase
results disagree with original C and are rejected. Native object builds
are duplicated byte-identically, export ABI and zero relocations/
external dependencies/undefined imports are checked.

```sh
python3 -B tests/linux_ctype_native_v1.py --compiler /path/to/compiler-rebuilt-2 --report /path/to/report-ctype.json
```

This is an ordinary scalar representation of original table semantics,
not replacement of Linux's externally visible data symbol, locale API,
kernel call sites, performance, or complete Linux acceptance (HOLD).
