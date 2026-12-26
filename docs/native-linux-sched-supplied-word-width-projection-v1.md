# Original cross-width anonymous numerical word sequence conversion

This isolated HIA candidate handles the original lib/bitmap.c bitmap_from_arr32/bitmap_to_arr32 on LP64 and bitmap_from_arr64/bitmap_to_arr64 on ILP32 as anonymous explicitly supplied integer vector projections. It concerns no actual bitmap, permissions, resource representation, state, security or hardware. Source and output are disjoint caller-owned numerical copies. No original Linux source replacement or actual kernel execution.

ABI native_linux_sched_supplied_word_width_projection_v1(readbuf input,u64 nbits,u64 mode,mutbuf output)->u64 effects(read,write,trap). nbits 0..32768. Let B32=ceil(nbits/32)*4 and B64=ceil(nbits/64)*8. Mode 0 models LP64 from_arr32 (B32→B64), mode 1 LP64 to_arr32 (B64→B32), mode 2 ILP32 from_arr64 (B64→B32), mode 3 ILP32 to_arr64 (B32→B64). Every mode requires exact input and output shapes; other count/mode/shape rejects -22 without writes. Empty input/output are legal no-access. Numerical wire is explicit little-endian copied word values. Widening reads one or two low/high halfwords, zeroes absent odd upper half, and masks final 64-bit word. Narrowing selects the low or high 32-bit half and masks the final 32-bit word. All bits above nbits are cleared in the output, exactly matching the original profile-specific tail operations.

The independent model interprets the anonymous numerical sequence as one arbitrary-width nonnegative integer, masks nbits and emits the exact destination width extent. Original C uses exact extracted function bodies, BITS_TO_LONGS/DIV_ROUND_UP and BITMAP_LAST_WORD_MASK, plus the original C GENMASK_ULL/type-max/check macros used in the ILP32 to_arr64 source. Only ordinary isolated compiler glue is provided (including empty sparse-only __force annotation). True ELF32 i386 and ELF64 x86-64 C O0/O2/UBSan trap profiles; not actual big-endian-machine evidence. Five original typed relocations to the exact existing #438 little-endian ordinary word getters/writers.

3,452 profile rows, 6,904 native calls and 10,356 original C rows, 1,701 source/destination extent changes, 2,484 nonzero input padding cleared observations, and all four branches. Additionally 6,904 separate host-level actual reverse native calls match the original low nbits with the original source extent; these are not an internal typed graph or new original C samples. 534 invalid no-write calls, 8 empty null calls, missing-provider link refusal, four actual compiled mutants. No real bitmap or kernel call, production adoption or source replacement.

Replay:
```
python3 tests/test_linux_sched_supplied_word_width_projection_v1_native.py \
 --compiler /path/to/compiler --qemu-i386 /path/to/qemu-i386 \
 --source-bundle /path/to/pinned-bundle --build /path/to/empty-output
```
