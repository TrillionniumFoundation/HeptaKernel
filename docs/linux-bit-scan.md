# Linux scalar bit scans in HIA

Status: the frozen source passed two identical original HIA compilations and one reviewed GNU11 GCC/native campaign. The finite run returned all 699,840 expected HIA results and matched the Linux functions and independent mathematical oracles. Complete linked text, metadata and original output custody also passed. Kernel and guest acceptance remain untested.

The frozen source implements scalar first-set-bit and last-set-bit operations for the complete u32 or u64 domain. A zero input returns zero; nonzero bit positions are one-based.

## API and scope

Source [src/linux_bit_scan.hepta.in](../src/linux_bit_scan.hepta.in) is Git e14280f013433cae97b001e80c2accbfbb2a4f32 and uses the existing hepta.hia.program.link-views.v1 profile.

| Export | HIA signature | Result |
| --- | --- | --- |
| native_linux_ffs | (u32) -> u32 | Zero for zero; otherwise one plus the number of trailing zero bits |
| native_linux_fls | (u32) -> u32 | Zero for zero; otherwise the bit length, in 1..32 |
| native_linux_fls64 | (u64) -> u32 | Zero for zero; otherwise the bit length, in 1..64 |

All three exports declare trap effect8. Their only checked operation is a logical right shift by1, which is valid for every admitted input. There are no imports, calls, memory operations, views or borrow lifetimes in the HIA source. Its shape is three functions,12 blocks and23 typed operations.

ROOT read the29 current ordinary linux_ HIA source bodies, totaling135970 bytes, and found no native_linux_ffs/native_linux_fls/native_linux_fls64 or generic_ffs/generic_fls export. The preserved export inventory is in reciprocal source relation3f4d5c9340eb5d83c65970fc6f8f78816c6685ea at checkpoint cca9e7a5a005d7d2d9f05d59b0f037daf3250d51. This is a gap in that scalar export collection. Existing find-bit routines, internal bit scans and other kernel or archive bodies are outside this absence claim.

## Fixed Linux reference

All four whole original files are retained from [gregkh/linux at7595a62d45ee1a2297eafa5f2ef5d0a45142d84d](https://github.com/gregkh/linux/tree/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/asm-generic/bitops).

| Original header | Git blob | Preserved definition |
| --- | --- | --- |
| ffs.h | 5ff2b7fbda6d8c129223811bdcf7ab1a330516d5 | Complete generic_ffs |
| fls.h | 8eed3437edb95c1c4b2427efdec726e60847175f | Complete generic_fls |
| __fls.h | 35f33780ca6c37275b71db029b27b8c1d2f8968b | Complete generic___fls, including its conditional64-bit step |
| fls64.h | b5f58dd261a3707df3a69a04fb6d1b5c8e04a43c | Complete BITS_PER_LONG==64 fls64 |

The usable [reference header](../tests/linux_bit_scan_reference.h), Git2f08ed314d75ac088f61ea339b9475b36e32964f, contains those exact definitions. The [source relation](../compatibility/linux-bit-scan-source-relation.json) records their full text, original offsets, reference offsets and whole-header reconstruction.

The reference fixes LP64: CHAR_BIT8,32-bit int/unsigned int and64-bit unsigned long. Static assertions require the complete two's-complement int32 range and arithmetic signed right shift. This pins the implementation-defined signed shifts inside generic_ffs.

For ffs, the fixture copies a uint32_t object's bits into an int with memcpy before calling the unchanged original. No out-of-range unsigned-to-signed cast is used. Under the asserted int width and range, every copied32-bit pattern is a valid int representation. The returned int is in0..32 and converts exactly to u32. generic_fls receives the original unsigned32-bit value. fls64 receives a uint64_t adapted as __u64.

generic___fls is undefined for zero. Its complete original fls64 caller returns0 before that helper is called. The reference binds __fls to generic___fls locally and refuses a preexisting __fls macro that would alter this binding.

Existing __always_inline and __attribute_const__ macros are reused. The header removes only definitions it introduced. A preexisting BITS_PER_LONG is accepted only when64; a local definition is cleaned up. These host adapters make the original definitions usable by the dedicated GNU11 fixture without changing their function bodies.

## Full-domain source argument

### First set bit

For nonzero input x, after k iterations of the advance block:

- remaining=floor(x/2^k);
- position=k+1;
- the k lower bits of x are zero.

The scan block returns position when remaining is odd. Otherwise it shifts once and increments position. A nonzero u32 has a lowest set bit, so the first odd remainder occurs at k=v2(x), with0<=k<=31. The result is1+v2(x), and position never exceeds32. The zero input returns before entering scan.

The Linux generic_ffs implementation skips zero groups of16,8,4,2 and1 bits. Arithmetic sign extension does not change the lower bits that locate the first set bit. Each skipped group is zero; both implementations therefore compute the same one-based lowest set-bit position, including bit31 and negative int representations.

### Last set bit

For word width W=32 or64, the invariant after k advances is remaining=floor(x/2^k) and count=k. Each advance divides by2 using a logical shift. The first zero remainder occurs immediately for x=0, or at k=floor(log2(x))+1 for nonzero x. Hence the functions return the bit length, bounded by W.

The HIA counter is u32 for both widths and cannot wrap at a maximum of64. Every shift count is exactly1 and smaller than its operand width. The source's wrapping count addition therefore has the same value as ordinary integer addition throughout the admitted domain.

generic_fls and generic___fls locate the highest nonzero group, using unsigned masks and left shifts. Their successive group tests preserve the location of the highest bit. generic_fls returns its one-based32-bit position; generic___fls returns a zero-based long position and its guarded fls64 caller adds1. Both coincide with the bit-length invariant above.

This is a manual source proof over the full mathematical domains. Compiler translation and machine execution remain separate obligations.

## Finite fixture and independent oracles

The [C fixture](../tests/linux_bit_scan_native.c), Git5e1ca0f7d87b865fbdc9f34984fa7e931499c6f3, calls each HIA result once per listed case and compares it to both the exact original C function and an independent oracle. The C oracles use unsigned remainder-by2 and division-by2 loops. They do not use compiler bit-scan builtins or the original mask-and-shift definitions.

| Ordered group | u32 cases, two exports per case | u64 cases, one export per case |
| --- | ---: | ---: |
| x=0..65535: u32 x,x<<16,~x; u64 x,x<<16,x<<32,x<<48 |196608|262144|
| Every bit b:2^b,2^b-1,2^b+1 |96|192|
| Every two-bit combination i<=j |528|2080|
|8192 xorshift64 samples: low32,high32,full64 |16384|8192|
| Total |213616|272608|

There are486224 input cases and699840 HIA returns:2*213616+272608. The recorded native run completed every return, each with one top-level Linux comparison and one mathematical return comparison. The eight control-oracle evaluations below are counted separately.

The order is fixed: the dense loop checks its three u32 variants, then four u64 variants for each x; the two edge loops follow; then u32 pairs, u64 pairs and the random loop. Repeated values are intentional cases, not removed duplicates. Zero appears in three u32 cases and five u64 cases.

Every C fixture shift has a count below the operand width. The dense48-bit shift widens to u64 first. The highest edge powers are2^31 and2^63, so adding1 cannot overflow. The dense uint32_t loop reaches65536 and terminates without wrapping.

The xorshift64 seed is243f6a8885a308d3, with left13/right7/left17 updates in unsigned64-bit arithmetic. Its final state after8192 samples isba114be8d6d145c5.

The fingerprint is FNV-1a64 with offset14695981039346656037 and prime1099511628211. Each folded word contributes eight bytes, least-significant byte first. A u32 case folds32,group,input,actual_ffs,actual_fls; a u64 case folds64,group,input,actual_fls64. The expected fingerprint is37dbcd9a437710f5.

Eight numeric controls require rejection of wrong results: three zero-to-one errors; off-by-one values for bit31 ffs/fls and bit63 fls64; confusing the lowest and highest bit of0x80000001; and reporting64 for0x7fffffffffffffff. These are expected-value comparator controls. No mutated HIA or illegal input is run.

## Authored arithmetic data and recorded finite qualification

The independent JavaScript method b71d9bd4fe8fb2d253ad2001977027f35f55fef7 uses BigInt binary-string length and lowest-set-bit mathematics. It separately checks exact divisibility for the lowest bit and power-of-two intervals for the highest bit. It evaluates neither the HIA source nor the C functions.

Its single pure-data run completed all699840 expected result values and the eight numeric controls. The complete result is2acef5a78abed61d2c7a530e992baf57718dcd0f. This establishes the authored input sequence, arithmetic expectations, counts and fingerprint.

The frozen expected stdout is one334-byte JSON line, Gitb4e4e3e924a62b63577e631b83b7f083dc45205b, SHA256 d8dcae16cf2b1bddb7632de167ba5f8c5318f0457d2050a7669fedf14887a142. The actual native stdout matched every byte, including the final LF, before parsing its NATIVE_NUMERIC_PASS result.

Expected HIALVW01 metadata contains three320-byte records after a32-byte header, totaling992 bytes. The signatures are[3]->3,[3]->3,[1]->3, with effect8, contract1 and zero call sites. The canonical symbol layout starts with null0 and local .text1; the exported functions have indices2,3,4. The raw predicted identity is07de068b40fa6ae477efb805a9fc3ca6f0c0488c; its complete hex file is3e29eeed14122784dc5944b2bd5824d4f561d2eb.

## Actual compilation, native run and saved bytes

The original HIA source e14280f013433cae97b001e80c2accbfbb2a4f32, C fixture5e1ca0f7d87b865fbdc9f34984fa7e931499c6f3 and reference2f08ed314d75ac088f61ea339b9475b36e32964f were unchanged. Two original HIA compiler calls produced the same3,424-byte object, Git79ee83ea6227d2fe89ca2ab1c26d5e24bd27a055, SHA256 f62d42087cadc622dbd84e9613d7cd6e66ca55fb70539878c60b8f0eed8f67d1. Complete canonical layout and all992 predicted metadata bytes matched. The original compile scene, both streams from each call and the earlier data-only sealing failure are preserved by READY371384858c0ff4d41d30feddb152054ae0a5f2cf.

ROOT launched the single frozen native request after current input admission. Original terminalbee046 exited0; GCC and native both exited0 with empty stderr. The owner cleanup records were closed with no signals or reaped leftovers. Original execution receipt7f50a616ed98046d727e20432c4ae78e0528d694 and report7ac0a8155fb76b0a567d5a9b0952f1654f859400 retain the complete argv, limits, result and output identities. The actual counts are213616 u32 cases,272608 u64 cases and699840 HIA/Linux/oracle comparisons, with fingerprint37dbcd9a437710f5.

The21,704-byte native ELF is Git38b75b5e5747cdc3be9bc671302bbc2ffb4d19b1, SHA2563672459af714ee00af1d9c998e70b1db6c76d1618b547d243c1bb2b591f2bbd2. Frozen checkerdb4a6a770f43bfce7bf7e93afb772d4d6f6722b6 was called once on saved bytes and producedba598da475bf4e16369e86a031b6406e14a544dd. It compared the entire1,607-byte object text and992-byte metadata against the linked ELF, checked one common placement for all three exports, no object relocations and a nonexecutable GNU_STACK. It did not rerun the native program.

The native delta archive311ce5ad6dea43fc25505be17990219ae04ebf4e and complete Base64 transport73830265f1c601e96d89dd581b34f59454351858 preserve14 original native-plan/output files plus ROOT's original receipt. Manifest609eabfd4ab593dff1fa97abc5396e3d08610b49 and custodyd956c8e016564ef56ab7531efadccab00a0830d8 bind every member's full bytes and mode. All132 retained input/output/tool paths were checked again, including the complete recovery parent and its transports. Prior compile archives and49 qualification files were referenced and checked rather than duplicated in this delta.

The historical qualification workspace disappeared before this campaign. Recovery reportdf3d58593a744f9540797ac64f995ad1ac1dd88c binds exact historical bytes in49 new data copies; no continuity of the missing old path or qualification re-execution is claimed. During sealing,142 physical files used61,066,442 bytes; including the204,800-byte logical TAR,61,271,242 bytes were charged against128 MiB. This is measured archive admission, not a real-time disk quota.

The [ABI](../compatibility/linux-bit-scan-abi.json) now binds these actual results and preserves the original source checkpoint. The source proof covers the mathematical domains; this machine campaign is finite. No kernel/guest entry, hardware/IRQ/SMP behavior, kernel-stack analysis or hermetic host SDK was tested. These records do not claim full Linux acceptance or equivalence to architecture-specific assembly.
