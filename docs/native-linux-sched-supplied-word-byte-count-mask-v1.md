# Original wordpart byte-count macro: anonymous numeric values

The public original GPL-2.0 macro aligned_byte_mask(n) in include/linux/wordpart.h is qualified solely as an integer-count expression. No actual address, alignment operation, memory access, string scanning, security decision, device or system state is involved. The original source is unchanged.

ABI native_linux_sched_supplied_word_byte_count_mask_v1(u64 n,u64 mode,mutbuf output)->u64 effects(write,trap). Mode 0/1 selects LE32/LE64, mode 2/3 selects BE32/BE64 numeric formulas. Require 0<=n<w/8 and exact eight-byte output; malformed count, mode or shape returns -22 without writing. Output is LE u64 of the original unsigned long bit value, zero-extended for 32-bit modes. The exact original literal macro unsigned shift formula is used and the independent model computes n low or high bytes set. The result is numerical only.

All 24 defined count/width/branch combinations are exhaustively tested with two cold HIA images, true i386 and LP64 C at O0/O2/UBSan trap, and exact existing #438 typed output provider. The original signed-int count profile n=-1 and n=w/8 each trap with UBSan in both formula branches and widths (8 actual original traps); they are not extrapolated or silently accepted. BE formula selection is not a physical big-endian machine run. Three compiled mutants, missing provider link refusal, and no-write controls are retained.

Replay:
```
python3 tests/test_linux_sched_supplied_word_byte_count_mask_v1_native.py \
 --compiler /path/to/compiler --qemu-i386 /path/to/qemu-i386 \
 --source-bundle /path/to/pinned-bundle --build /path/to/empty-output
```
