# Copied scalar word-part and repeat-byte values

Six independent scalar entries preserve the original unsigned
upper/lower 16/32 extraction and REPEAT_BYTE/REPEAT_BYTE_U32
arithmetic from include/linux/wordpart.h, pinned Linux
7595a62d45ee1a2297eafa5f2ef5d0a45142d84d.
REPEAT_BYTE multiplies by the unsigned-long repeat factor,
including wrap for inputs above 255; REPEAT_BYTE_U32 then
narrows the result. The actual C host is LP64. The oracle executes
both unsigned 32-bit input and unsigned 64-bit input forms in
that LP64 ABI; this is not an ILP32 host or a physical CPU profile.
No aligned_byte_mask, actual memory reads, device or network
operations, live kernel state or production route changes.

171,788 actual HIA calls, 343,576 original C UBSan calls (O0/O2)
and an independent integer model agree. The corpus includes every
16-bit input to REPEAT_BYTE_U32, all 256 byte input values for
all entries, extreme words, and deterministic random inputs.
Actual typed gate24 admitted one object, six records, zero
relocations; loaded text equals admitted text. Six compiled
semantic mutants detected, two malformed graphs refused with
untouched output. Raw stack 776/744/776/744/760/776 bytes,
conservative 6448/6352/6448/6352/6400/6448 all <=16384.
Actual protected 16 KiB host pthread replay of all calls with
4 KiB caller reserve and two guard faults succeeded. Full Linux
acceptance and production remain HOLD.

```sh
python3 -B tests/linux_wordpart_values_v1_run.py \
 --core-compiler /path/to/qualified/core/native-compiler-rebuilt-2 \
 --compiler-dir /path/to/qualified/disjoint \
 --upstream-dir /path/to/pinned/source/files \
 --output /absolute/new/output-directory
```
