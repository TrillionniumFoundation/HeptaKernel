# Ordinary native Linux Base64 conversion

The selected ordinary bounded candidate implements the exact pinned
Linux base64_encode and base64_decode entry semantics for the original
three alphabets: standard, URL-safe and IMAP. Output is explicitly
not NUL-terminated; the optional padding mode and canonical unused
tail bits are preserved. The ordinary input limits are 65536 encoding
bytes and 262144 decoding bytes; unrecognized variants or malformed
capacities return a separate sentinel.

The decoding path first determines the number of bytes the original
valid/invalid prefix would produce, then checks the proposed bounded
output capacity, and replays the same native decoding core to write
the prefix. Thus an ordinary malformed capacity is refused before
writing, while genuine original malformed Base64 preserves fully
decoded earlier groups and returns -1 exactly. It does not silently
accept trailing junk or noncanonical tail bits, and it does not
overwrite untouched output bytes. This is byte conversion, not a
constant-time/security, key handling, or network implementation.

The exact retained original C file (its original static forward and
reverse tables and both functions) and header compile at -O0/-O2
and signed/unsigned char with ordinary header shims. Results are
observations of those actual compiled C profiles, including original
signed negative shifts in invalid input checks, not a portability
claim for arbitrary C semantics. Against an independent integer/
Python standard-library model with guard pages and canaries, 257,196
valid-domain rows and 771,588 C comparisons pass: 71,228 encode and
185,968 decode. 102,962 original invalid input returns include
7,580 with visible partial output. Six malformed ordinary adapter
refusals leave memory untouched and 12 original zero-extent cases
execute with inaccessible guard pointers. All 65,537 bounded encoder
reciprocal count quotients equal integer division by three. The
compiled wrong canonical mask wrongly accepts AB== and is rejected
by the original C and independent model. Actual repeated HIA
compilation is byte-identical; no import or final relocation exists.

Replay:
```sh
python3 -B tests/linux_base64_native_v1.py --compiler /path/to/compiler-rebuilt-2 --report /path/to/report.json
```

Production kernel integration, architecture porting, timing/security
and complete Linux acceptance remain HOLD.
