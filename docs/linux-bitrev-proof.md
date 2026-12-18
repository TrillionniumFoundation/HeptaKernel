# Scalar bitreverse proof obligations

## Mathematical contract

For width w in {8,16,32}, define R_w(x) = sum(((x >> i) & 1) * 2^(w-1-i), i=0..w-1). Its input is any u32 and its result lies in [0,2^w-1]. Bits outside the low w positions do not participate. Therefore zero maps to zero, all low-w ones map to themselves, and R_w(R_w(x)) = x & (2^w-1).

## Complete HIA path

Each export has one entry block and no branches or calls. It first ANDs its input with 2^w-1. At stage s in {1,2,4,...,w/2}, its mask selects the lower s positions of each 2s-position group. It calculates:

`right = (previous >> s) & mask`
`left = (previous & mask) << s`
`next = left | right`

The two pieces occupy disjoint halves. A stage swaps each pair of neighboring s-bit groups. After stage 1 each two-bit group is reversed. If each s-bit group is already reversed, swapping two such groups gives the reversal of their 2s-bit concatenation. Induction through the last stage gives the stated full-width reversal.

The operation consists only of masks, shifts and disjoint ORs, so every output bit is a linear projection of one input bit over GF(2). Checking zero and all 32 input basis bits for each width is a finite confirmation of the permutation equations over the full u32 domain. This supports the mathematical argument, not a claim of executing every compiled u32 input.

## Checked arithmetic and language boundaries

Every shift count is one of 1,2,4,8,16, strictly less than the u32 width. Before every left shift, the stage mask clears every source bit whose shifted position would exceed the selected width. Even if a checked shift rejects value overflow as well as a bad shift count, every admitted input is safe: the maximum left-shift result is no greater than 0xffffffff. No integer addition, pointer arithmetic, buffer load, store or allocation appears in any HIA path.

Every entry has a distinct block parameter and distinct result names. There are 3 functions, 3 blocks, 90 operations and 93 block-parameter/result declarations; per-function counts are 24,31,38. Definitions use one LF after each end, matching the original compiler's lexical requirement.

## Linux correspondence and independent reference

Linux's public 8/16 macros initialize a u8/u16 local before their selected reversal. The explicit HIA width mask produces exactly that conversion for every u32. The original generic8 table and generic16 composition use at most 8-bit values shifted by 8, which fit signed 32-bit int after promotion. The original constant8/16 macro's largest promoted left shift is at most 65535 << 8 = 16776960; it also fits signed 32-bit int.

The original generic32 body instead shifts a promoted u16 by 16. That C path is not used as an all-domain oracle. The original constant32 macro has a u32 local in every stage, making its shifts unsigned. It swaps groups in descending order, whereas HIA swaps them in ascending order; both map bit i to bit 31-i. The complete source-data relation preserves the excluded generic32/public32 bodies as evidence without compiling them into the reference header.

The C position oracle independently enumerates each input bit and puts it directly at its reflected index. It neither reads the upstream table nor uses the grouped-swap algorithm. Every primary HIA call must agree with it and the selected exact Linux expression. Involution then verifies the second HIA call against the directly masked original input. Full u64 observation checks the native return carrier on both calls.

## Evidence boundary

The authored JavaScript arithmetic method was executed as ordinary controller data. It checks the complete 256-byte upstream table, 395376 planned primary inputs, all 99 u32 zero/basis cases, involution and four wrong-equation controls. It does not parse or interpret HIA operations, invoke the C fixture, use the compiler or execute an ELF image.

The original compiler has now produced two identical 4,456-byte objects with both calls exit 0 and empty stderr. Actual complete metadata confirms 3 exports, [3] -> 3, effect8, contract1, no imports/CALL relocations and 992 bytes. Exactly one GNU11 GCC build and one native invocation then returned exit 0 and empty stderr; 790,752 HIA entries matched the independent oracle and the exact selected Linux expressions. These are finite execution observations, distinct from the mathematical all-u32 argument above.

The saved linked-byte checker compares the entire original 2,625-byte HIA text and all 992 metadata bytes to the actual native image, including each export placement and the nonexecutable stack. Complete native report, terminal, original streams/image, post-run tool/input identities and the 19-member new-original archive are preserved under `validation/linux-bitrev-native-8180`. Prior compile/qualification bytes are referenced without re-execution. Caller stack, live kernel/guest and hermetic host-environment qualification remain outside this proof.
