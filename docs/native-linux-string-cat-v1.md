# Ordinary bounded Linux concatenation with linked HIA providers

The ordinary HIA exports implement generic Linux v7.3.4
`strcat(mutbuf,readbuf)`, `strncat(mutbuf,readbuf,count:u64)` and
`strlcat(mutbuf,readbuf,count:u64)`. Every mutable destination view must be
disjoint from its live source view. The caller uses the already pinned and
qualified `native_linux_strlen_v1`, `native_linux_strnlen_v1` and
`native_linux_memcpy_v1` functions. It ends its temporary read loan on
destination after finding the terminating NUL. A derived mutable loan covers
only the appended byte range during the actual memcpy call, and is ended
before storing the new terminator in the parent destination.

All original-valid captures must have their required NULs within the first
65536 bytes; bounded ncat may copy count bytes from an unterminated source
capture if count is fully captured, or stop at an earlier NUL. The requested
count (where supplied) and destination result must be bounded by 65536.
Both strcat and strncat return destination base offset 0; strlcat returns
the initial destination length plus full source length, even when truncated.
strncat with zero count immediately returns 0 without dereferencing either
view, matching original C. Otherwise insufficient destination, missing NUL,
or malformed count/capture returns 0x8000000000000000 without destination
mutation. For strlcat the original `BUG_ON(dsize >= count)` case is outside
the C-valid domain: the adapter refuses it rather than reproducing a kernel
BUG side effect. Valid strlcat requires count within destination capture,
and keeps one byte for the appended terminator.

Pinned original C functions are compiled O0 and O2 without modifying their
bodies. A minimal BUG_ON shim would trap if invoked, but no invalid C
BUG_ON path is called. The Python model independently builds exact mutated
destination bytes and checks scalar returns. Guard pages, read-only source
canaries, full mutable destination/canaries, empty and truncated cases,
unterminated bounded sources, size cap, invalid unchanged destination, and
real inaccessible pointers at ncat count zero are checked.

The actual caller's four PLT32 relocations (two strlen, one strnlen, one
memcpy) and import ABI are validated; all provider sources/objects are pinned.
The ordinary symbolic static linked image has no unresolved import,
dynamic dependency or remaining relocation. Removing any provider fails
linking. An unchanged caller linked to a separately compiled wrong memcpy
provider which skips copying produces a wrong destination and is rejected.

```sh
python3 -B tests/linux_string_cat_native_v1.py --compiler /path/to/compiler-rebuilt-2 --report /path/to/report-cat.json
```

Production kernel linkage/dispatch, architecture-specific overrides,
FORTIFY, performance and full Linux acceptance remain HOLD.
