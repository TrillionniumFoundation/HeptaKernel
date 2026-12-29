# Original full-word NOT and bitwise blend of anonymous numerical vectors

This isolated candidate qualifies the original lib/bitmap.c __bitmap_complement and __bitmap_replace only as arithmetic on anonymous explicitly supplied fixed-width copied numerical words. A blend mask is a mathematical vector, not a permission, authorization or resource decision. No actual bitmap, system memory/state, device or kernel behavior is read or changed. Original Linux sources remain unchanged.

ABI native_linux_sched_supplied_word_vector_not_blend_v1(readbuf input,u64 nbits,u64 mode,mutbuf output)->u64 effects(read,write,trap). Modes 0/1 select NOT32/NOT64; modes 2/3 select blend32/blend64. nbits 0..32768, L=ceil(nbits/w)*(w/8). NOT takes exactly L input bytes and blend exactly 3L concatenated disjoint old/new/mathematical mask word vectors. Output shape exactly L. Shape, mode and count rejection return -22 before writing. Success returns zero and original full selected-width word output, including existing last-word padding; unlike the prior weight semantics, the original helpers deliberately transform every allocated word.

The independent model treats each vector as one arbitrary-width integer at the exact allocated extent: NOT is width-limited complement; blend is (old & ~mask)|(new & mask). The original reference executes exact extracted C bodies and BITS_TO_LONGS scalar dependency macros from pinned Linux 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. True i386 and LP64 O0/O2/UBSan trap profiles, distinct local reference arrays, input invariant and out-of-range canaries. Four actual typed relocations to exact existing #438 little-endian word getter/writer values.

3,572 profile rows, 7,144 native calls, 10,716 actual original C rows. 3,319 partial-word rows, 1,923 nonzero written padding cases, 583 zero/582 full/606 mixed mathematical blend masks. 406 invalid no-write calls, 8 empty null input/output calls, missing-provider link rejection and four compiled semantic mutants. No actual Linux source replacement, live kernel calls or production selection.

Replay:
```
python3 tests/test_linux_sched_supplied_word_vector_not_blend_v1_native.py \
 --compiler /path/to/compiler --qemu-i386 /path/to/qemu-i386 \
 --source-bundle /path/to/pinned-bundle --build /path/to/empty-output
```
