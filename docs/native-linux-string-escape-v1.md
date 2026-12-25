# Ordinary native generic Linux string_escape_mem

The ordinary HIA adapter `native_linux_string_escape_mem_v1` implements
the exact pinned v7.3.4 generic C binary escape formatter. Its logical
parameters are three borrowed views: mutable output, read-only input, and
a read-only configuration. The input/output view lengths represent C isz
and osz respectively (maximum 65536 and 262144 bytes). Configuration is
eight little-endian flag bytes (low32 used, like the original unsigned
int) followed optionally by the NUL-terminated dictionary (maximum
4096 bytes including NUL). A configuration of exactly eight bytes means
NULL dictionary. An empty dictionary string is equivalent to the original
empty only parameter. This encoding keeps the operation within the
ordinary six-register-word borrowed-view ABI without raw pointer access.
The input and dictionary may contain aliased read-only storage; output
must be disjoint.

The original flag order, dictionary inclusion/exclusion and append
semantics, and ASCII/printability rules are preserved, including the fact
that original strchr treats NUL as a match for any nonempty dictionary.
Space, special, null, octal and hex escapes follow the original priority;
octal precedes hex if both are set. The output is not NUL-terminated.
The return is the total *would-be* output length even when output is
truncated. Writes go only to the fitting prefix and preserve all
remaining canaries. Too-small or unterminated configuration, oversized
view or other malformed capture returns 0x8000000000000000 without
destination mutation. Zero-sized input and output preserve original
no-access behavior when the configuration is valid.

The actual native caller imports the previously qualified strlen,
strchr, isascii and isprint symbols from two pinned provider modules.
All four PLT32 relocations and ABI imports match and resolve in an
ordinary symbolic static link, with no remaining relocations,
undefined symbols or external dependencies. Missing either provider
fails linking. A separately compiled wrong ctype table provider produces
an incorrect printable-character escape through the unchanged caller;
a separately compiled wrong octal-vs-hex priority caller also fails
the unchanged original C and independent model.

Exact original C definitions, original strchr, original hex tables and
header helper, original string_helpers header flag values, and original
ctype header/table are compiled O0/O2 signed/unsigned char. The test
covers every one of 512 flag combinations with all 256 input byte
values both with NULL dictionary and a nonempty dictionary, more
dictionary/append/truncation combinations, long binary inputs and
would-be lengths, exact output/canaries, malformed and zero ranges.

```sh
python3 -B tests/linux_string_escape_native_v1.py --compiler /path/to/compiler-rebuilt-2 --report /path/to/report-escape.json
```

This is an ordinary bounded byte formatter, not the allocation or kernel
logging escape interfaces, architecture/production call-site adoption,
unchecked raw C ABI, performance or complete Linux acceptance (HOLD).
