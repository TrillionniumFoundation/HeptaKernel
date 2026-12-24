# Ordinary native Linux string_unescape

The exact generic Linux v7.3.4 `string_unescape` and four internal
space/octal/hex/special helpers are represented by two ordinary native
HIA adapters:

* `native_linux_string_unescape_v1(mutbuf,readbuf,size:u64,flags:u64)`
  takes disjoint live destination/source captures.
* `native_linux_string_unescape_inplace_v1(mutbuf,size:u64,flags:u64)`
  uses one capture for original in-place unescaping. The read loan for
  each token is ended before emitting bytes in the parent mutable buffer.
  Output position never advances beyond the consumed input position.

Both require a NUL-terminated captured source (NUL within the first
65536 bytes). For nonzero size, destination must contain the specified
size (<=65536); size zero represents the original unbounded option,
checked conservatively with destination capacity at least original length
plus NUL. The bounded budget for this option is length+1, which preserves
the original unbounded output decisions because each iteration consumes
at least as many raw input characters as its budget decrement. Any
malformed capture returns 0x8000000000000000 before mutation.
The return is the number of bytes emitted before the mandatory final NUL.

The state machine preserves the original priority of SPACE, OCTAL, HEX,
SPECIAL flags and the literal fallback. It treats size as the original
loop budget rather than merely an output-byte limit: after encountering
a backslash and non-NUL following byte with remaining budget >1, an
extra budget unit is consumed even if a single decoded byte is emitted.
Octal accepts up to three digits and the third only if the first two
accumulate a value below 32 (e.g. \400 consumes only its first two
digits). Hex accepts lowercase 'x' followed by one or two hex digits.
An escaped NUL may appear before subsequent emitted bytes; the final
terminator is nevertheless written exactly in the original output position.

The native caller actually imports the pinned previously qualified HIA
strlen, isodigit and hex digit providers (six original native PLT32
relocation sites, two per provider). Exact source/object hashes, ABI,
ordinary static symbolic link with no remaining relocation/undefined
symbol/externally loaded dependency, and missing-provider failures are
checked. A compiled wrong budget-decrement caller and a byte-identical
caller linked against a wrong compiled digit provider each produce wrong
output that the original C and independent model reject.

The original string_unescape and four internal helper definitions,
original header flag constants, original Linux ctype header/table,
and original hex_to_bin definition are compiled unchanged at O0/O2
signed/unsigned char. The test runs all 16 flag combinations, all 256
possible first escape bytes, size truncation boundaries, octal range
limits, incomplete or unsupported sequences, embedded decoded NUL,
long and randomized strings, both original disjoint and in-place
mutations on separately guarded captures, and malformed unchanged
destination. All source/canary checks concern bounded ordinary memory.

```sh
python3 -B tests/linux_string_unescape_native_v1.py --compiler /path/to/compiler-rebuilt-2 --report /path/to/report-unescape.json
```

Other overlapping source/destination layouts, unbounded unchecked
captures, reverse string_escape_mem, allocation/user-pointer helpers,
production kernel/linker integration, architecture variants, performance
and full Linux acceptance remain HOLD.
