# Ordinary MAC-address text parsing

The original pinned Linux lib/net_utils.c mac_pton accepts exactly
six hexadecimal pairs separated by colons within the first 17 bytes.
Trailing bytes are not interpreted, NUL before byte 17 rejects, and
the original two-pass sequence validates every character before
writing any of the six output bytes. This candidate handles only
ordinary disjoint readable and mutable bounded memory; it does not
send network traffic, modify network configuration or implement any
kernel or device operations.

The ordinary boundary adapter checks accessible prefix length using the
qualified native strnlen. A short terminated input rejects like C; a
nonterminated undersized view or undersized output after successful
validation returns the separate malformed sentinel. Original rejection
takes precedence over the output extent: even an inaccessible output
on invalid text remains untouched.

The actual original C function, original string length and hex helpers,
ctype header/table and the exact two header constants are retained and
compiled -O0/-O2, signed and unsigned char. An independent Python
model plus guard pages and canaries compares 21,282 valid rows and
63,846 original C comparisons: 4,903 accepted, 16,379 rejected
unchanged. 17 position-by-all-256-byte mutations, trailing data,
short terminated extents, mixed case, and random input are included.
Three malformed cases refuse unchanged and the original C no-access
output rejection is replayed. Three actual imported native providers
supply five PLT32 call relocations, final linkage has zero relocations,
and each missing provider fails linkage. A separately compiled wrong
ctype provider clears the uppercase A hexadecimal flag with all three
other objects unchanged; the actual validation rejects a good string,
while the qualified provider accepts and decodes it.

Replay:
```sh
python3 -B tests/linux_mac_pton_native_v1.py --compiler /path/to/compiler-rebuilt-2 --report /path/to/report.json
```

Production dispatch and full Linux acceptance remain HOLD.
