# Ordinary match_uint and match_u64 wrappers

These two original Linux parser.c wrappers operate only on captured
ordinary byte substrings. The candidate uses the actual existing
native match_strlcpy, kstrtouint (decimal base 10), kstrtoull (base
0 autodetect), and memcpy providers rather than reimplementing
the already qualified strict numeric parsers. No configuration,
device, network, mount or permission operation is performed.

The explicit proposed ABI accepts a read-only span, disjoint mutable
result and 32-byte mutable caller workspace. The first 24 bytes
represent the original NUMBER_BUF_LEN automatic buffer, including
copy of at most 23 bytes and NUL. The final eight bytes represent a
separate temporary value; known disjoint ranges are borrowed in real
native code for the provider calls. The original substring length
>=24 yields ERANGE after copying that prefix, even if embedded NUL
would otherwise parse. On shorter spans the original provider error
is propagated before touching the result; only success copies the
typed 4/8-byte result. Insufficient result extent on a successful
parse is a separate adapter sentinel without result writes.
The workspace is explicitly caller-owned scratch, not an additional
production kernel output: its actual bytes/canaries are tracked.

The original C bodies and exact original kstrtox, string and ctype
dependencies compile -O0/O2, signed/unsigned char. An independent
integer/lexical model and complete writable guard states agree on
19,256 valid-domain rows and 57,768 original C comparisons:
2,999 success, 14,006 EINVAL, 2,251 ERANGE. Six original failure
controls use inaccessible result pointers; four malformed adapter
result/workspace controls preserve the result. An independently
compiled wrong uint base (autodetect rather than decimal) wrongly
rejects "08" while the four other provider objects are unchanged.

The two existing numeric provider source SHA-256 values are pinned
from the original main source; their independently compiled native
objects are used in this actual five-module linked image. Four typed
PLT32 targets from the new wrapper are resolved; each missing
provider fails linkage. Final image has zero relocations or unresolved
imports. This is a new ordinary linked qualification of the exact
provider source, not a claim of identity with prior different build
artifacts.

Replay:
```sh
python3 -B tests/linux_match_unsigned_native_v1.py --compiler /path/to/compiler-rebuilt-2 --report /path/to/report.json
```

Production dispatch and complete Linux acceptance remain HOLD.
