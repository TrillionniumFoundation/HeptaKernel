# Ordinary lowercase/uppercase native hexadecimal pack profiles

The pinned original Linux hex.h defines lowercase and uppercase
nibble table macros and two inline byte-pack functions. This
ordinary native provider implements the exact low-nibble masked
lower/upper mappings and two-byte lower/upper pack profile.
Each byte-pack entry masks the raw input to its original u8
semantics by extracting the low nibbles, preserves all unrelated
destination bytes, returns the original two-byte pointer offset,
and refuses a malformed output extent smaller than two unchanged.
The four entry points share one internal nibble mapping function.

The exact original hex_asc/hex_asc_upper tables from lib/hexdump.c
and original header macros/inline functions are retained and
compiled -O0/O2 signed/unsigned char. An independent literal digit
model compares 29,184 valid scalar and guarded output rows and
87,552 original C comparisons, including every byte, high-bit
aliases, fixed-seed raw u64 values and multiple output extents.
Four malformed ordinary adapter refusals remain unchanged.
The compiled wrong uppercase base turns original F into G in
both actual scalar and byte-pack paths and is detected.
Actual native duplicate compilation is byte-identical, with no
imports or final relocations.

Replay:
```sh
python3 -B tests/linux_hex_nibble_pack_native_v1.py --compiler /path/to/compiler-rebuilt-2 --report /path/to/report.json
```

Production dispatch, timing/security and full Linux acceptance
remain HOLD. This is generic ordinary bytes only; no kernel logging,
key or privilege actions are implemented.
