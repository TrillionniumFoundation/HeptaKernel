# Ordinary native HIA substring search

Two ordinary HIA exports implement the generic Linux v7.3.4 `strnstr` and
`strstr` functions against the exact original pinned C definitions.

* `native_linux_strnstr_v1(haystack:readbuf, needle:readbuf, count:u64)`
  uses count as the binary range length; an embedded NUL in the haystack
  does not itself terminate the search. The NUL-terminated needle uses the
  original strlen semantics.
* `native_linux_strstr_v1(haystack:readbuf, needle:readbuf)` searches only
  the NUL-terminated haystack prefix.

Both return a first matching offset (including 0), or UINT64_MAX if no
match, never allowing a borrowed pointer to escape. Missing captured NULs
or insufficient extents return 0x8000000000000000. The needle's first NUL
must be within its first 4096 captured bytes. For strnstr, the requested
haystack count is limited to 65536; for strstr its first NUL must be within
its first 65536 captured bytes. Original no-access branches take precedence:
an empty needle returns the starting offset before dereferencing haystack
or checking its range, and strnstr with count smaller than the nonempty
needle returns absence without loading haystack.

The test extracts the exact upstream strnstr/strstr/strlen/memcmp definitions
and renames their symbols to ensure the reference does not use libc's search
implementation. It compiles the reference at O0 and O2, including the original
64-bit efficient-unaligned memcmp selection. An independent bounded byte
model uses Python's first-substring search semantics. Guard pages and
read-only source canaries cover exhaustive small byte sequences including
embedded NUL, repeated prefixes, the last legal offset, cap edges, randomized
cases, and no-access precedence with inaccessible haystack pointers. The
compiled negative control omits the last legal candidate offset; it fails
against the unchanged original C and independent model.

```sh
python3 -B tests/linux_string_substr_native_v1.py --compiler /path/to/compiler-rebuilt-2 --report /path/to/report-substr.json
```

The HIA object is built twice and checked for equality, explicit ordinary
borrowed-view ABI, exports, absent relocations, imports and dependencies.
Kernel call-site adoption, other architecture or FORTIFY overrides,
asymptotic or wall-clock performance qualification, and complete Linux
acceptance remain HOLD.
