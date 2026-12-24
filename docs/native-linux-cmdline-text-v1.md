# Ordinary captured text membership and token-split offsets

The two remaining original generic source text helpers
parse_option_str and next_arg are qualified as ordinary caller-owned
memory operations only. They do not read real boot arguments,
device configuration, module options, or permissions, and never
execute or apply any resulting value.

The read-only membership function compares literal text at
comma-delimited boundaries, including original empty-string
corner cases and literal multi-token patterns. It uses the actual
previously qualified native strlen and bounded memcmp providers.
A NUL-empty text returns false before reading the option even
if that view is inaccessible. Malformed required text/option
termination is a separate bounded adapter refusal.

The in-place splitter accepts only a mutable caller-owned byte
view containing a NUL within 4096 bytes and a disjoint output
view for two little-endian u64 offsets. Original leading quote,
quote-state whitespace, first nonzero equals-position behavior,
value/outer quote stripping, delimiter NUL update and trailing
whitespace skip are preserved. Parameter and optional value
offsets replace raw pointers (all-ones denotes null value);
the returned scalar is the original next offset. Actual native
isspace and skip_spaces providers supply the original character
and suffix rules. Results remain ordinary text and offsets,
never interpreted as actual configuration.

Exact original Linux C functions, original skip_spaces/string
and ctype dependencies compile -O0/O2 signed/unsigned char.
A separate literal/byte-sequence model compares 20,786
valid-domain rows and 62,358 original C comparisons, including
every byte in text/membership and split positions, quotes, multiple
equals, embedded NUL, high-byte whitespace and bounded inputs.
A five-step actual mutable token-split sequence adds 15 original
C comparisons, with full input mutation and offsets matched at each
step. One original empty-text no-access control and six malformed
ordinary adapter controls pass unchanged. A compiled wrong equals
gate and separately compiled wrong actual ctype space flag cause
distinct split failures; the latter changes only that provider
with all four other object identities intact.

The actual five-module 32-export native image has 14 typed
PLT32 relocations, all resolved. Repeated compilation/linking is
byte-identical; omitting each imported provider fails linkage.
No final relocations or unresolved imports remain.

Replay:
```sh
python3 -B tests/linux_cmdline_text_native_v1.py --compiler /path/to/compiler-rebuilt-2 --report /path/to/report.json
```

Original production dispatch and complete Linux acceptance remain
HOLD. No real configured state is read or modified.
