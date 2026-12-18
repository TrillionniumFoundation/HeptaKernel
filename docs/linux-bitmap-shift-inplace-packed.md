# Packed bitmap shifts in place

The two exports in `src/linux_bitmap_shift_inplace_packed.hepta.in` shift one packed bitmap left or right in place. Their borrowed x86-64 signature is `(pointer, byte_length, u32 shift, u32 nbits) -> u32 status`. They need only `ceil(nbits/8)` bytes, accept unaligned storage, and preserve additional capacity.

## Checked behavior

An empty bitmap returns 0 before inspecting the length or accessing memory, regardless of shift. For a nonempty bitmap, shift greater than nbits returns 1; otherwise a short view returns 2. Both refusals leave memory unchanged. Accepted calls return0, shift the meaningful bits, and clear unused high bits in the last packed byte. Shift zero preserves meaningful bits while normalizing padding. Shift equal to nbits clears the packed bitmap.

The buffer must be stable and exclusively mutable for the call. Left shifts traverse bytes downward, right shifts upward. Each contributing byte is read before its destination is written, and every temporary read loan ends before a store. There is no second buffer or partial-overlap route, and no concurrent/atomic mutation guarantee.

## Relationship to Linux

The semantic baseline is `gregkh/linux` commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, `lib/bitmap.c` and `include/linux/bitmap.h`. These HIA functions have a checked packed-buffer/status ABI, rather than the original pointer/pointer/shift/size C ABI.

For positive sizes and shifts smaller than the size, meaningful-bit results agree with the original generic functions, including exact in-place use. The source packet retains both complete generic bodies and both public wrappers. Generic left shift may leave word padding different from its small-constant wrapper. Zero padding, the empty return, exact-size clearing and overshift refusal are explicit adapter rules; undefined C scalar shifts and oversized generic zero-fill bounds are excluded from comparison.

## Actual verification

Two invocations of the unchanged original 58c compiler produced the identical 11,056-byte object `56c4211475a2ea9c4705ebdaff706d3ca285fa14`, with exit 0 and empty stderr. The original canonical reader checked all 672 metadata bytes and 9,540 text bytes, the two export wrappers and the zero-import/zero-relocation layout.

One GCC 14 link and one native process then passed 53,240 public calls: 29,586 successes, 13,840 overshift rejections and 9,814 short-view rejections. The matrix has 142 sizes, deterministic shifts, three payload patterns and guard/unaligned/extended/short placements. Fifty-six additional NULL or protected-memory controls exercise empty/invalid/short priority, including upper-u32 counts.

The independent bit-at-a-time oracle checked 55,168,704 meaningful bits. Complete writable-buffer comparisons covered 653,524,992 bytes. A second reference used the pinned Linux generic bodies for 26,820 admitted calls and 51,216,174 meaningful bits. All original streams, requests, input snapshots, object, executable and terminal records are retained. There was no HIA recompile after the two successful original calls, no replay, and no guest invocation.

The largest successful fixture allocation represents 65,537 bits. Full-u32 arithmetic has a source proof and upper-domain rejection controls; a successful 512 MiB maximum allocation was not tested. Raw Linux C ABI integration, kernel consumers and full Linux acceptance remain open.

A separate saved-byte pass reused the unchanged original physical-link and ELF readers. It matched every one of the 9,540 HIA text bytes and all 672 metadata bytes in the actual native executable, checked both exported spans and its nonexecutable stack, and executed no compiler or subject.
