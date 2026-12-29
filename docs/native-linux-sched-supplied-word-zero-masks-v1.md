# Generic word-at-a-time ordinary anonymous scalar mask values

Candidate only. No actual text scan, string, pointer/address, system memory, device, filtering, security decision or live state. The pinned original generic header's has_zero, prep_zero_mask, create_zero_mask, and find_zero mathematical values are evaluated for anonymous explicitly supplied unsigned integer words. The original header is GPL-2.0. Original source remains unchanged. The separate zero_bytemask macro and architecture-specific overrides are not included.

ABI: native_linux_sched_supplied_word_zero_masks_v1(u64 x,u64 mode,mutbuf out)->u64 effects(write,trap). Mode 0/1 selects generic LE32/LE64 formulas; mode 2/3 selects generic BE32/BE64 formulas. Invalid modes, x above UINT32_MAX in 32-bit modes or output shape other than exactly 40 bytes return -22 without a write. Success gives five LE u64 fields: raw has_zero value; its original data out value; original prep_zero_mask; original create_zero_mask; original find_zero. For raw==0 the final two fields are adapter sentinels zero and UINT64_MAX, not calls to the original create/find. No actual buffer or scanning data enters the algorithm; the result is an isolated fixed numerical record.

The original raw zero indicator is nonzero iff the anonymous word has a zero byte, but carry/borrow may flag additional high bits. The generic big-endian prep formula produces exact zero-byte high bits; the generic little-endian prep is raw unchanged, and its create formula yields the mask of bytes preceding the first zero in little-endian significance order. The independent model simulates per-byte borrow/carry for the raw value, and computes the result index directly from the anonymous word's byte values. The original 32-bit signed-long count formula is only executed on created masks from nonzero raw detection, fitting signed long. Generic BE prep's signed-long result is converted back to the original unsigned-width bit pattern; the actual two's-complement profiles are recorded.

The original header body and exact REPEAT_BYTE macro are fixed by the public Linux tree at 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. Only kernel include directives are removed for isolated host C execution. Separate generic LE and BE preprocessor branch profiles are tested at true ELF32 i386 (pinned QEMU) and ELF64 x86-64; selecting BE formula does **not** establish an actual big-endian machine run. The output uses five typed relocations to the existing exact #438 canonical unaligned LE64 writer, not a new provider.

89,004 profile rows, including all first-byte positions and absence, two cold HIA runs, true C O0/O2/UBSan trap at each width/branch, 536 original raw false-high rows, guarded output and four compiled mutants. These counts are numerical profile coverage, not Linux kernel implementation or actual source replacement. No live kernel calls or production adoption.

Replay:
```
python3 tests/test_linux_sched_supplied_word_zero_masks_v1_native.py \
  --compiler /path/to/compiler --qemu-i386 /path/to/qemu-i386 \
  --source-bundle /path/to/pinned-bundle --build /path/to/empty-output
```
