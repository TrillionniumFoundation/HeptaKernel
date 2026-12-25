# Ordinary native Linux string-array matching

The original generic Linux v7.3.4 `match_string` and
`__sysfs_match_string` functions are represented by checked ordinary
HIA adapters named native_linux_match_string_v1 and
native_linux_sysfs_match_string_v1.

Three read-only borrowed views carry the descriptor table, captured string
bytes, and query C-string. The table format is an 8-byte little-endian
original count n, followed by 16-byte records (LE64 string-byte offset,
LE64 captured string length). Offset UINT64_MAX is the original NULL
array entry; n=UINT64_MAX represents the original NULL-terminated scan
option. Each reached record must be fully captured and its offset/range
must be inside the at-most-65536-byte string storage capture. The record
view can share underlying read-only storage with other entries or query.
No arbitrary pointer is encoded or dereferenced.

The scan returns the first matching zero-based index, or -EINVAL in
u64 representation on original absence, count exhaustion or NULL entry.
The record-count cap is 4095. Running out of available descriptors or
exceeding cap before original termination, malformed ranges or C-string
captures returns 0x8000000000000000. The original n=0, first NULL and
early-match returns take precedence over later records or query accesses.
The descriptor adapter preflight is stricter than the original raw C
pointer array and does not claim kernel ABI replacement.

The caller has two actual native imports to strcmp and sysfs_streq. It
borrows each reached string slice, calls the already qualified comparator
and ends the loan. The native graph selects the consolidated v2
strcmp/strncmp/ctype chain, the verified string helper sysfs_streq
module, and their exact pinned transitive string/ctype providers.
All 18 graph relocations and import ABI matches are validated before
ordinary symbolic static linkage; there are no remaining relocations,
external dependencies or undefined imports. Removing each imported
provider module fails linking. Two independently compiled wrong
providers (strcmp omitting the terminating-position compare and
sysfs_streq reversing the trailing-newline check) change the actual match
return while the top-level caller bytes remain identical.

The original C match_string, __sysfs_match_string, sysfs_streq and
strcmp definitions are compiled O0/O2 signed and unsigned char.
The harness supplies real independent original pointer arrays whose
pointers address the same authorized synthetic guarded strings capture,
rather than feeding C the HIA descriptor representation. The independent
model uses checked offsets and C-string prefix/newline matching.
All ordered byte pairs per export, duplicate/NULL/aliased records,
first match, last admitted entry, prefix mismatches, exact cap exhaustion,
malformed rows, real inaccessible array/query pointers at zero or NULL
precedence, and early-match ignored malformed tail are checked.

```sh
python3 -B tests/linux_string_match_native_v1.py --compiler /path/to/compiler-rebuilt-2 --report /path/to/report-match.json
```

The production kernel pointer-array ABI and callers, user pointer and
allocation behavior, architecture-specific variants, performance, and
complete Linux acceptance remain HOLD.
