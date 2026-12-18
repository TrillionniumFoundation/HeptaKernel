# Checked Linux jhash2

This source implements one checked, borrowed-buffer adapter for Linux `jhash2` at commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. It does not implement the byte-oriented `jhash` or the fixed-word variants. The current artifact is source-only. Compiler acceptance, emitted object bytes, native tests and kernel integration have not been observed.

## Interface and result encoding

`native_linux_jhash2_checked(readbuf words, u32 length, u32 seed) -> u64` has read/trap effects and no imports. On x86-64 LP64 the readbuf is a pointer and a 64-bit byte extent, followed by the two 32-bit scalar arguments. Success is the zero-extended 32-bit hash. A short view returns exactly `0x100000000`. The full 64-bit value must be checked before extracting a hash.

A 32-bit sentinel cannot distinguish failure: at length zero the hash is `(0xdeadbeef + seed) mod 2^32`, so the seed ranges over every possible hash. In particular, seed `0x21524111` yields zero and seed `0x21524110` yields `0xffffffff`. The new status encoding therefore changes the external ABI from Linux's raw-pointer interface.

The defined borrowed view has stable readable backing for its claimed extent. Length zero returns before inspecting the view length or its data. For a positive length, the component first computes `4*u64(length)` and checks the complete extent. A short view returns before every load. No path stores to the source.

## Full u32 length domain and byte order

The resource byte count is computed after widening. Its maximum is `4*(2^32-1)=17179869180`, which fits the 64-bit target usize without wrap. This differs deliberately from the initialization length term: Linux evaluates `length<<2` in u32, so the component narrows the already computed byte count back to u32 for hashing. The two meanings must not be conflated. Lengths `0x40000000`, `0x80000000` and `0xffffffff` with small views remain short, even though their hash initialization term wraps.

Each numeric word is assembled as `b0 + 2^8*b1 + 2^16*b2 + 2^24*b3`. That explicitly defines a little-endian byte adapter and permits unaligned byte views. The Linux reference is evaluated on a separate typed/aligned u32 array containing these numeric words. An unaligned byte pointer is never cast into an original C u32 pointer. The adapter is scoped to the current x86-64 little-endian LP64 borrowed ABI; it is not a claim about arbitrary platform ABIs.

## Lane arithmetic and rotation

Every add and subtract in initialization, mix and final uses a u32 wrapping operation. Every XOR therefore consumes and produces a normalized 32-bit lane. This normalization occurs before each rotation, so an intermediate bit32 cannot leak back into a low bit through a right shift.

For every private call to rotate, `1<=k<=25`. The helper computes `u32(u64(x)<<k) | (x>>(32-k))`. For normalized x, the widened left shift is below `2^57`, and both shift counts are inside their widths. Its low 32 bits equal `rol32(x,k)`. The helper is private; no wider public contract for arbitrary shift values is claimed.

The six mix steps retain the exact Linux assignment order and lane dependencies: subtract, XOR with the designated rotation, then the indicated lane addition. The seven final steps also retain the exact XOR/subtract order. The relation artifact contains the entire original macros and rol32 body, not abbreviated formulas. All original source files are preserved separately.

## Prefix and tail invariant

For positive original length n, after g complete groups, the remaining length is `r=n-3g`, the byte offset is `12g`, and a,b,c are the Linux states after the same groups. The scan enters another mix only when `r>3`. It consumes words `3g,3g+1,3g+2`, then decreases r by3 and advances the byte offset by12. Thus each iteration strictly decreases a nonnegative integer, and no 32-bit underflow is possible.

On exit, `r in {1,2,3}`; the number of groups is `floor((n-1)/3)`. The tail handles word2 for r=3, then word1 for r>=2, then word0 for all positive r, matching C fallthrough ordering. Exactly one final transformation follows. Length3 has no mix and a three-word final tail; length4 has one mix and a one-word tail; length6 has one mix and a three-word tail. The separate zero branch has no mix, final or read.

During a prefix group, its greatest byte offset is `12g+11 <4n`. During the tail, its greatest byte offset is exactly `4n-1`. The admitted extent is at least4n. Consequently every one-byte load is in the borrowed view, every offset remains below `2^34`, and address arithmetic does not wrap. The four-byte reader itself has index0..3 and shifts0,8,16,24. Its zero accumulator and nonoverlapping byte lanes form the intended u32 numeric word. No extra-capacity byte participates.

## Provenance and implementation reuse

The HIA byte reader is derived from the complete already preserved bitmap-weight reader with exactly two textual edits: its private name and the loop byte count8->4. The byte-bit shift constant stays8. The source-relation file records complete old/new functions and both inverses. The remaining hash code is new HIA implementing the complete fixed Linux macro/function semantics.

The standalone C reference preserves the complete original `rol32`, `__jhash_mix`, `__jhash_final`, initialization macro and `jhash2`, including original bodies and comments. Only the standalone surrounding includes, width assertions, typedef declarations and local GNU fallthrough definition are authored. The complete fixed type headers establish unsigned 32-bit types. No pointer arithmetic or data access occurs in original C jhash2 when length is zero.

## Qualification boundary

The source inventory at HeptaKernel checkpoint `860376f523ce73b7db204e34d972fc78fd18c10b` records all492 source-file names and reads all31 ordinary `linux_*.hepta.in` bodies, totaling141182 bytes. It finds no Jenkins/jhash-family named implementation in that scope. It is not an equivalence search over unrelated private kernel code.

The expected canonical .hia.abi is352 bytes: one export with parameters[6,3,3], result1, effects10, symbol2, call_sites0 and contract1. This is a prediction, not an observed object. Private HIA calls do not become external import metadata. The source has4 functions,18 blocks and20 private calls; no external import is introduced.

A future finite fixture will compare full u64 results against both the complete Linux C reference and a separately expressed arithmetic oracle, cover zero and the3/4-word boundary, seeds and modular wrap, exact/extra/short extents, unaligned bytes, huge-length short views, and complete source preservation. No-backing FFI probes, if used, will be labeled outside the valid-view domain. These planned tests and a mathematical source argument do not replace actual compiler/native evidence or establish a kernel integration result.
