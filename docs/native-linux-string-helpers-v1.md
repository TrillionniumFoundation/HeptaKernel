# Ordinary generic Linux string helper functions

Native HIA provides checked ordinary adapters for four functions from
the exact pinned v7.3.4 `lib/string_helpers.c`:

* skip_spaces returns the first non-space offset; classification is the
  exact original Linux `isspace` table, including byte 0xa0.
* strim removes trailing whitespace by writing one terminating NUL
  (not by clearing every trailing byte), then returns the first
  non-whitespace offset. All-whitespace strings become empty at offset 0.
* sysfs_streq compares strings with identical contents, or one extra
  final newline on either side. Trimming one newline off *both*
  strings would be wrong for some pairs of repeated newlines.
* strreplace replaces all matching bytes in the original terminated
  prefix, including when the new value is NUL. The scan still continues
  through the original length after inserting a NUL and never replaces
  the original terminator.

Each captured C string must contain NUL within its first 65536 bytes;
invalid/missing termination returns 0x8000000000000000 without mutable
buffer changes. Returned C pointers are represented as relative offsets;
no borrowed pointer escapes. Mutable input is one captured buffer. Any
additional live views obey the ordinary disjoint mutable-view contract.

The actual native caller imports the previously verified HIA strlen,
isspace, and memcmp providers. Its eight actual PLT32 relocation targets
and matching ABI are checked, all exact provider source/object hashes
are pinned, and symbolic static ordinary linkage removes all relocations,
undefined imports and external dependencies. Missing any provider fails
linking. Separately compiling an incorrect ctype provider for byte 0xa0
with the identical caller detects actual skip/trim errors. Separately
compiling an incorrect memcmp provider that returns equality on a mismatch
with the unchanged caller detects wrong sysfs comparison.

The independent model implements the original byte-space set, exact
trim and replacement outputs (including unchanged suffix canaries), and
single-side final newline equivalence; original C references compile
exact extracted definitions, original strlen and original ctype header/
table at O0/O2 signed/unsigned char. Every ordered byte pair is exercised
for strim, sysfs_streq and strreplace, along with long and randomized
captures, multiple newlines, high bytes, cap and malformed-NUL refusal.
Guard pages and full mutable-buffer canaries verify exact mutations.

```sh
python3 -B tests/linux_string_helpers_native_v1.py --compiler /path/to/compiler-rebuilt-2 --report /path/to/report-helpers.json
```

Allocation/user-pointer helpers, FORTIFY and logging, production kernel
call sites/linker, other string_helper functions, architecture-specific
variants, performance and complete Linux acceptance remain HOLD.
