# Original logical left/right shifts of anonymous numerical word vectors

This isolated opt-in HIA candidate models only anonymous explicitly supplied disjoint 32-/64-bit numerical word arrays. It neither reads nor modifies a real kernel bitmap, permission or resource representation, actual system memory/state, security decisions or hardware. Original Linux lib/bitmap.c __bitmap_shift_right/left are the exact C arithmetic reference bodies; no live Linux implementation is replaced. Linux original header and source are locked at 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. Only relevant original bodies and scalar macro lines are extracted. Ordinary C memset glue writes solely the isolated reference's local output bytes.

ABI native_linux_sched_supplied_word_vector_shift_v1(readbuf input,u64 nbits,u64 config,mutbuf output)->u64 effects(read,write,trap). Config=(unsigned 32-bit shift<<2)|mode; mode 0/1 means right32/right64 and 2/3 left32/left64. nbits is 0..32768. Input and result shapes must each equal ceil(nbits/w)*(w/8), and copied views are disjoint. Reject nonrepresentable config, nbits beyond bound, invalid shape, or off=floor(shift/w)>lim=ceil(nbits/w) before any result write. The original dangerous off>lim domain is **never executed** in C; no claim about undefined original output is made. On valid input output bytes contain original full selected-width word values, not actual bitmap state.

For right shift the original reads mask the final source word to nbits before moving bits, so full output is the mathematical logical n-bit right shift with high padding zero. Left shift preserves the original full allocated-word arithmetic, including output padding that can remain nonzero, and processes words in reverse order. Independent model uses arbitrary-width integers and exact allocated extent rather than copying the original per-word loop.

Portable numerical C subset is right off<=lim and left off<lim. Left off==lim (including empty nbits) requires original unsigned lim-off-1 conversion to signed int k. That conversion is implementation-defined; the actual GCC ILP32/LP64 profiles explicitly verify k=-1, then execute the original function and observe all-zero output. These 1,896 profile-specific rows are **not** counted as portable C-defined. Right off==lim is ordinary C-defined and also all zero. The copied HIA contract models the tested GCC representation for that separate branch, not a universal signed narrowing guarantee.

15,506 profile rows: 13,610 portable-defined and 1,896 separately identified original GCC-profile rows. 31,012 native calls, 46,518 original C rows (40,830 portable, 5,688 profile) over true i386 and LP64 at O0/O2/UBSan trap. Every shift remainder for both widths/directions, 4,138 left output padding-nonzero cases, 5,584 right nonzero input padding cases, empty and full-boundary cases. Four actual typed relocations to exact existing #438 unaligned getter/writer provider. 272 invalid no-write calls, 80 valid off==lim calls with no input dereference, missing-provider link refusal and four compiled mutants. No actual source replacement, kernel calls or production adoption.

Replay:
```
python3 tests/test_linux_sched_supplied_word_vector_shift_v1_native.py \
 --compiler /path/to/compiler --qemu-i386 /path/to/qemu-i386 \
 --source-bundle /path/to/pinned-bundle --build /path/to/empty-output
```
