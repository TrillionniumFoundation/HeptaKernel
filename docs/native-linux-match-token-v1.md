# Ordinary text match_token and bounded substring captures

The selected ordinary native candidate implements the pinned generic
Linux parser.c match_one and match_token text behavior only. It does
not actually act on any parsed option, modify configurations, or
implement mount, allocation, kernel/user-pointer or privilege paths.

The proposed ordinary ABI passes input text, one immutable descriptor/
pattern byte view, and a separate mutable capture byte view. The table
starts with a little-endian u64 count from 1 to 128, then count records
of three u64 words: token (low signed 32 bits), pattern offset, pattern
extent. Offset all-ones and extent zero represents the original null
fallback pattern; other offsets point within the combined view after
the record roster. The input/pattern extent caps are 4096, combined
table cap 65536. A capture view contains at least six u64 offset words
(from/to for each of the original MAX_OPT_ARGS=3 slots). The caller's
unchanged offset words, including the optional all-ones null sentinel,
remain byte exact. The tokens are only returned, not interpreted.

The same internal scan first validates the reachable descriptors with
capture writes disabled, then replays with writes enabled. It rejects
an adapter-malformed reachable table unchanged, but honors the original
first match without touching a later malformed unreachable descriptor.
On valid tables the original partial capture changes across failed
patterns and fallback are retained exactly.

The literal prefix, escaped percent, width-limited string, decimal/
unsigned/octal/hex captures reproduce the original semantics. The
original permissive simple_strtol/toul end-pointer scan is deliberately
not replaced with strict kstrto*; it may consume a minus without digits
or explicit 0x without digits and ignores numeric width, and width
overflow saturation and signed int narrowing match the original.
Two actual qualified providers (strlen and hex_to_bin) resolve four
PLT32 calls; missing either fails linkage. The final linked ordinary
image has zero relocations.

Exact original match_one/match_token and their original Linux
string, simple numeric scan and ctype source dependencies compile
-O0/O2 signed/unsigned char. An independently written lexical model,
true original C pointer tables and pointer-to-offset normalization
compare 10,244 guarded valid rows and 30,732 original C comparisons,
including 3,751 fallback rows with partial capture writes. Ten malformed
descriptor/input/output controls refuse unchanged. One early accepted
row ignores a later malformed record. A separately compiled wrong
argument-count cap drops the third true capture with both external
provider objects unchanged and is detected.

Replay:
```sh
python3 -B tests/linux_match_token_native_v1.py --compiler /path/to/compiler-rebuilt-2 --report /path/to/report.json
```

Production dispatch, kernel allocations, other parser functions and
complete Linux acceptance remain HOLD.
