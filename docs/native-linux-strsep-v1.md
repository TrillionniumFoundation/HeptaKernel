# Ordinary stateful Linux strsep in native HIA

`native_linux_strsep_v1(buffer:mutbuf, delimiter:readbuf, cursor:u64)`
implements the pinned generic Linux v7.3.4 strsep operation over one
bounded mutable C-string capture (maximum extent 65536) and a disjoint
read-only delimiter string. The original C `char **s` pointer state is
represented by a scalar offset into this one capture; no borrowed pointer
escapes. NULL cursor is 0xffffffff. Return packs token offset into low
32 bits and updated cursor into high 32 bits; each NULL field is
0xffffffff. Both NULL fields (UINT64_MAX) represent no token. Invalid
capture returns 0x8000000000000000 without mutable-buffer change.

The native caller borrows the suffix starting at the current cursor,
actually calls the previously qualified linked `native_linux_strpbrk_v1`,
ends the read loan, and only then replaces the delimiter byte with NUL.
On a delimiter hit, the next cursor is the byte after it. On absence,
the next cursor is NULL and no mutation occurs. Empty tokens are returned
including at consecutive or trailing delimiters. A NULL current cursor
returns no token without accessing either pointer; an empty input C
string returns its empty token without accessing delimiters. Other
captures must satisfy the provider's NUL bound, including the delimiter
NUL within its first 4096 bytes.

The actual caller's one PLT32 relocation/ABI import is validated against
the exact previously qualified native strpbrk provider source and object.
Static symbolic ordinary linking leaves no relocation, unresolved symbol
or external dependency. A missing provider fails linking. The unchanged
caller linked to a separately compiled wrong-membership provider changes
both the chosen token boundary and mutable bytes, and is rejected.

Exact original C definitions of strsep, strpbrk and strchr are compiled
with renamed symbols at O0/O2 and signed/unsigned char. The test runs
complete token sequences on independently guarded buffers, retains and
compares the C pointer-to-pointer state as relative offsets, and compares
full mutations/canaries with an independent Python token model. Every
ordered source/delimiter byte pair is included, plus repeated delimiter,
empty and trailing token, NULL cursor, high-byte, random, cap and
malformed inputs with no mutation. Native build attempts are repeated
byte-identically.

```sh
python3 -B tests/linux_strsep_native_v1.py --compiler /path/to/compiler-rebuilt-2 --report /path/to/report-strsep.json
```

Production kernel call sites/linker, architecture overrides, FORTIFY,
performance and complete Linux acceptance remain HOLD.
