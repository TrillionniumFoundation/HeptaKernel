# Linux scalar byte-swap rewrite

`src/linux_swab.hepta.in` supplies `__swab32(u32) -> u32` and
`__swab64(u64) -> u64` for every value of their unsigned types. The names are the
existing Linux function-like macro interfaces, now realized as ordinary
linkable HIA scalar functions. The component has two single-block functions,
52 typed instructions, two returns and no imports, calls, memory operations,
loops or borrowed views.

The fixed original is Linux commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, primarily
`include/uapi/linux/swab.h`. Its full bytes and eight supporting Linux headers
are retained. The complete constant macros, generic inline functions, public
dispatch blocks and x86 architecture functions appear verbatim with exact
byte ranges and identities in the source relation. The configuration mapping
also records the kernel aliases and the 64-through-32 route.

The proof expresses the input as four or eight bytes and shows that each
masked, bounded shift moves one entire byte to its reversed position. The
destination lanes are disjoint, so the balanced OR tree is exact. This proves
the full unsigned domain and the original generic numeric branches. Seven
independent bitvector counterexample queries and four fixed wrong-result
controls are prepared; none has run.

The unchanged original link-views profile encodes `effects(trap)` as 8. Every
fixed shift count is below its operand width, so the checked-shift trap is
unreachable for a typed input. The original metadata prediction is two 320-byte
records plus its 32-byte header, totaling 672 bytes. This does not widen any
existing graph metadata allowlist.

The source is ready for an independent review, followed by the existing
43-file, original-58c, two-call compiler boundary and a separately reviewed
native ABI fixture. Actual solver, compiler, ELF and native results are absent.
Pointer, in-place, array, 16-bit and word/byte-half swaps are not exported here;
this work does not certify their access behavior, a live kernel integration,
another ABI, or the correctness of a compiler or CPU implementation.

All 443 HIA source files at the fixed repository baseline were read and hashed
before this family was selected. The saved scan documents the exact name-based
coverage check and its limits. No refs or CI workflows are changed by this
source-only package.
