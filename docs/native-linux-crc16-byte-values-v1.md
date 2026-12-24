# Copied CRC16 single-byte numerical updates

Two isolated scalar functions reproduce CRC-CCITT reflected and
CRC-ITU-T forward single-byte arithmetic from explicit copied seed
and byte numbers, narrowed to original u16/u8. No actual buffer,
communication, device, cryptographic or security decision, state
or production path is read or changed.

The original byte functions and their complete 256-entry tables
from pinned Linux `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d` are
byte-exact. HIA obtains the original table index from the copied
numbers, then computes the table value through exactly eight
unsigned polynomial bit steps (original 0x8408 reflected or
0x1021 forward), and XORs the original retained seed portion.
The independent model uses a full-seed bit-at-a-time update instead
of a table decomposition. Algebraically each bit step is linear
over GF(2): the untouched high seed portion in the reflected
case shifts down by eight, and the untouched low portion in the
forward case shifts up by eight modulo 2^16. Therefore the
computed table-index transform plus original retained portion is
the same decomposition as the original byte formulas. This is
a numerical proof of source formula, not a claim that every
machine-code seed-byte pair was exhaustively executed.

159,680 actual HIA calls agree with independent full-seed model
and actual original C O0/O2 UBSan (319,360 original calls).
79,840 per mode, including every 65,536 seed at fixed byte zero,
every 256 table index at zero seed, selected diverse seeds across
all bytes and bounded random full-width truncation controls.
Eight actual compiled semantic mutations detected, two malformed
graphs refused without writing output; actual gate24 one object,
two records, no relocations, loaded native text checked.
Actual raw 1,176/1,272, conservative 7,648/7,936 <=16,384 both.
Actual protected 16 KiB host pthread replayed every call,
verified 4 KiB caller reserve and two guard faults. Full Linux
deployment and actual production acceptance remain HOLD.

```sh
python3 -B tests/linux_crc16_byte_values_v1_run.py \
  --core-compiler /path/to/qualified/core/native-compiler-rebuilt-2 \
  --compiler-dir /path/to/qualified/disjoint \
  --upstream-dir /path/to/pinned/source/files \
  --output /absolute/new/output-directory
```
