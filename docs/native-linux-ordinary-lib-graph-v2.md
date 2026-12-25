# Consolidated ordinary native Linux library candidate graph, v2

This graph selects the exact previously qualified native modules for
generic string/memory, hexadecimal conversion, UUID/GUID validation and
parse, BCD conversion, and ctype access and helper profiles. The v2
selection deliberately replaces only three source modules with
ABI-compatible mutually exclusive variants:

| Historical module | Selected v2 module | Real shared provider change |
|---|---|---|
| linux_string_search_v1 | linux_string_search_ctype_link_v2 | strncasecmp uses native_linux_tolower_v1 |
| linux_string_compare_v1 | linux_string_compare_ctype_link_v2 | strcasecmp terminator handling uses native_linux_tolower_v1 |
| linux_uuid_parse_v1 | linux_uuid_parse_ctype_link_v2 | validation uses native_linux_isxdigit_v1; parsing retains the native hex digit import |

Historical v1 source paths, reports and independent replay scripts remain
unchanged. The selected v2 modules expose the same function ABI as their
corresponding historical modules; **do not link both variants together**.
The v2 manifest explicitly records the selected exact sources, previous
hashes, current object hashes and actual imports. The common native ctype
data accessor/helper provider replaces the two duplicate private casefold
implementations within this candidate graph and supplies the original
Linux UUID validator's xdigit predicate. It does not replace the original
kernel C _ctype data symbol.

All 18 ordinary selected HIA modules are independently compiled twice,
and exact unchanged objects match their earlier qualifications. Every
actual import ABI/signature and 21 PLT32 relocation targets are examined.
The formerly separate library groups form one 62-export symbolic
static-linked ordinary object whose link is duplicate-byte-identical
and has zero remaining relocations, external dependencies or unresolved
imports. Removing any imported provider module fails linkage. The common
ctype provider is reached by five call relocations in three distinct v2
consumer modules.

The full prior valid row/sequence corpora are rerun through this same
linked image against the exact original C functions and independent
models. All previous result streams reproduce byte-identically:
1,670,261 native calls/sequence steps and 4,837,569 original C comparisons.
Every one of the 62 export entry points additionally executes an ordinary
boundary observation. A separately compiled incorrect ctype packed table
flips both the uppercase and hexadecimal flags for ASCII A while keeping
all 17 consumer/other object bytes unchanged: the real linked strncasecmp,
strcasecmp and UUID validation/parse operations detect the corresponding
wrong case/format behavior. This is actual provider substitution, not a
source-text assertion or duplicate mock.

Replay:

```sh
python3 -B tests/linux_ordinary_lib_graph_v2.py --compiler /path/to/compiler-rebuilt-2 --report /path/to/report-v2.json
```

Production kernel linking/dispatch, architecture-specific overrides,
FORTIFY, kernel data symbol replacement, 32-bit/big-endian variants,
sized_strscpy DCACHE/efficient unaligned paths, UUID random generation,
timing/side-channel, performance, and complete Linux acceptance remain
HOLD. The selected graph is an ordinary bounded semantic candidate only.
