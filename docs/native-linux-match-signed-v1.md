# Ordinary permissive numeric scanning and signed substring wrappers

The original simple_strtoul/simple_strtol LP64 end-pointer semantics
are distinct from strict kstrto* parsing. A shared ordinary native
scanner exposes one bounded end-offset entry and one value-plus-end
entry. The latter writes eight raw value bytes after a checked end
pass; the raw value may be every u64 bit pattern including the
ordinary metadata sentinel, which remains distinguishable through
the returned offset. The input is NUL-terminated within its 4096
byte view, start offset must be inside that prefix, base is normalized
to 0..16, and a flag selects optional minus handling. The original
unsigned saturation, sign wrap, prefix consumption and permissive
trailing text are preserved. Two actual prior native strlen and
hex_to_bin providers supply the three typed call relocations.

The actual generic Linux match_int, match_octal and match_hex
wrappers use that native permissive value+end provider, the prior
native match_strlcpy, and native memcpy. The explicit disjoint
caller scratch is exactly 32 bytes (24 original copy buffer, eight
temporary raw value bytes). The source's full substring extent
>=24 returns ERANGE after copying at most 23 bytes and NUL. Otherwise
the original simple_strtol result is checked for no consumed prefix,
then for signed LP64 to int32 range. It is intentionally not strict
kstrtoint semantics: "-" or explicit "0x" may be consumed without
digits, trailing junk is allowed, and saturation to all-ones may
yield a signed -1. Actual result is only copied on success, so
original failure need not access a result pointer. The caller scratch
is explicitly external workspace of this candidate, not a claimed
kernel original observable.

The original locked simple scanner functions, parser wrappers,
string and ctype functions compile -O0/O2 signed/unsigned char. A
separate lexical/integer model and real original end-pointer and
output comparisons pass 23,517 valid-domain rows (11,202 scanner
rows, 12,315 signed wrappers), 34,719 actual native calls and
70,551 original C comparisons. Wrapper returns: 4,640 success,
4,361 EINVAL, 3,314 ERANGE. Six original error cases execute with
inaccessible result pointers; ten malformed adapter controls retain
result bytes. A separately compiled saturation mutant changes the
ordinary shared scanner and causes the actual unchanged match_int
consumer to produce -2 instead of the original -1. The other five
object identities are unchanged. Real six-module native linking
resolves all imports with zero final relocations; omission of any
provider fails the link.

Replay:
```sh
python3 -B tests/linux_match_signed_native_v1.py --compiler /path/to/compiler-rebuilt-2 --report /path/to/report.json
```

The candidate performs only ordinary captured text conversion;
no configuration, mount, network, device, privilege or kernel
allocation action is performed. Production dispatch and full Linux
acceptance remain HOLD.
