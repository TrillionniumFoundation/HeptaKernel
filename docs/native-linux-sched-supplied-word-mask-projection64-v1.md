# Original 64-bit word mask scalar projection formulas

This isolated mathematical candidate handles the distinct scalar CONFIG_64BIT section in the original GPL-2.0 arch/x86/include/asm/word-at-a-time.h. It does not implement or execute actual architecture functions, memory helpers, text scanning or kernel operations, and does not repeat the already qualified generic 32-bit formulas. Only the three original selected scalar formulas are extracted and compiled in host C: create_zero_mask identity, zero_bytemask ((bits-1)&~bits)>>7, and find_zero __ffs(bits)>>3. The original header's distinct actual memory helper is not part of the extracted section or C compiler input. FFS mathematical reference is the exact original generic nonzero helper, not an assertion of actual x86-specific implementation execution.

ABI native_linux_sched_supplied_word_mask_projection64_v1(u64 mask,mutbuf output)->u64 effects(write,trap). Input is a nonzero anonymous 64-bit mask containing only the eight byte high bits (0x8080808080808080), the selected supplied numeric domain. Invalid mask (including zero) or non-exact 24-byte output returns -22 without a write. Success returns LE u64 created mask, byte-mask value and first high-bit byte index. Index uses exact #434 zero-based FFS typed provider, output exact #438 unaligned LE64 typed provider.

All 255 possible nonzero selected masks are exhaustively compared with actual original scalar C formulas on true LP64 three compiler profiles, independent first-byte model and two cold HIA graphs. Four typed call relocations, 228 invalid-mask and 20 invalid-shape refusal calls, both missing-provider links fail, identical-signature wrong FFS provider fails the semantic fixture, and three compiled arithmetic mutants. The full original source is locked as provenance; solely the scalar section plus generic FFS is compiled. No actual kernel, CPU control, register, memory/address, security or device work is present.

Replay:
```
python3 tests/test_linux_sched_supplied_word_mask_projection64_v1_native.py \
 --compiler /path/to/compiler --source-bundle /path/to/pinned-bundle \
 --build /path/to/empty-output
```
