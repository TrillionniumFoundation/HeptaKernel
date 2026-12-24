# Ordinary one-line hexadecimal buffer formatter

The native candidate implements only the exact original Linux
hex_dump_to_buffer from pinned lib/hexdump.c. It writes caller-owned
bounded text; it does not implement printk, logging, device access,
or any privileged kernel path. The selected profile is x86-64
little-endian, with the original native-endian group reversal for
2/4/8-byte groups. Rowsize (16/32 else 16), valid groupsize (1/2/4/8
else 1), fallback for incomplete groups, one-line input clamp,
ASCII-column spacing, empty input and the original overflow return
formula are retained. The bounded output length must not exceed 65536.
Two packed raw int fields preserve the original rowsize/groupsize
values while keeping the proposed ordinary ABI within six register words.

The test retains the exact original C function and hexadecimal
tables, original hex.h and exact ctype table. Four original C builds
(O0/O2, signed and unsigned char) and a separate Python text model
compare full output including canaries. 124,460 guarded valid rows,
497,840 C comparisons, 89,138 truncations, 7,040 zero extents.
The original no-access cases (zero capacity and one-character
capacity for group size one) also pass against inaccessible guard
pointers. One over-cap adapter refusal is unchanged.

The actual two typed PLT32 imports select the already qualified
native isascii and isprint provider; removal fails link. The final
linked ordinary object has no unresolved imports or relocations.
Two compiled negatives change either the nibble base or the actual
ctype provider's uppercase flag. The unchanged native consumer
detects an incorrect ASCII-column result in the latter.

Replay:
```sh
python3 -B tests/linux_hex_dump_buffer_native_v1.py --compiler /path/to/compiler-rebuilt-2 --report /path/to/report.json
```

Production kernel integration, big-endian, performance, printk
and whole Linux acceptance remain HOLD.
