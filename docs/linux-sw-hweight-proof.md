# All-input arithmetic proof for Linux software hweight

## Statement and fixed domain

The unchanged HIA source is2fc055f0af984da347679e5cfc4051e595670785. The compared C file is gregkh/linux@7595a62d45ee1a2297eafa5f2ef5d0a45142d84d, lib/hweight.c, blob0dfcafc3fd393dc0f929fdaeb730bdf765b1ad15. Let P_N(x) be the sum of input bits0 through N-1.

For every unsigned32 x, the first three exports return P_8(x), P_16(x), P_32(x). For every unsigned64 x, the fourth returns P_64(x) in unsigned64. The8/16 domains are all2^32 inputs; callers are not required to clear higher bits. The64 C return is unsigned long under the declared x86-64 LP64 data model.

The proof below is a mathematical derivation over finite unsigned words. The separately frozen SMT file asks for counterexamples to these propositions. Its expected UNSAT/SAT labels are a plan, not solver observations. No actual solver, HIA interpreter, compiler or native C ABI run occurred during preparation.

## 1. Typed operations and totality

All arithmetic in these four HIA bodies is int.add.wrap or int.sub.wrap at its declared width. Right shifts are int.shr.checked with same-width unsigned operands. The complete shift sets are:

- 8:1,2,4, all below32.
- 16:1,2,4,8, all below32.
- 32:1,2,4,8,16, all below32.
- 64:1,2,4,8,16,32, all below64.

Therefore every legal input follows one straight block and returns. No shift can take a trap path. Declaring effects(trap) remains required by the original language even though the constant counts make these particular executions total.

The fixed original encoding is alloc1/read2/write4/trap8. Original63016 effects definitions,5a509 word order and6fff metadata writing all agree. The preliminary statement trap2 was an attribution error and is corrected without changing the HIA, compiler or graph allowlist.

The Linux C operands are unsigned int or __u64; fast-multiplier constants have the appropriate unsigned type. Their shifts are within width. Unsigned addition, subtraction and multiplication are defined modulo2^width. No signed-overflow proviso is required for the arithmetic in this particular C file.

## 2. Pairs

Write an input two-bit lane as2b+a, where a,b are0 or1. Shifting right one and applying the repeating01 mask yields b in that lane's low position. Subtraction gives

(2b+a)-b = a+b.

This number is0,1 or2 and fits in that two-bit lane. The minuend is at least the subtrahend in every lane, so no borrow crosses a lane boundary. Consequently x-((x>>1)&0x55...) simultaneously counts each pair.

For8/16 the mask is only0x55 or0x5555, while the operand remains unsigned32. The low8/16 result of subtraction depends only on the low8/16 input: projection modulo2^N commutes with unsigned subtraction. Any higher unmasked input part cannot change the low residue.

## 3. Nibbles

Each two-bit pair count is at most2. The0x33... mask selects the first pair in each nibble; shifting by2 and applying the same mask selects its second pair. Their sum is at most4, so no carry leaves the four-bit lane. The value in each nibble is therefore exactly its four original bits' population count.

For8/16 this stage also removes all higher input information. The largest selected source bit is7 or15: the highest mask position is5 or13 and the shift is2. The unshifted mask is likewise confined to the selected low region. Thus the nibble-stage result is completely independent of input bits8..31 or16..31, respectively. This proves high-bit independence over full u32 domains rather than assuming a narrowed input.

## 4. Bytes

The low and high nibble counts of a byte are each at most4. Adding the value to its right shift by4 puts their sum, at most8, in the low nibble. This cannot carry beyond that nibble. Masking with0x0f0f... leaves one count c_j in each byte, with0<=c_j<=8.

The8 function ends at this stage using the final0x0f mask: its result is c_0=P_8(x), in[0,8].

The16,32 and64 functions keep the vector B=sum_j c_j*256^j. All bytes above the selected low region are zero after their masks.

## 5. Shift/add reduction

Adding B to B>>8 combines neighboring byte counters. After the next right shift/add by16, the low byte contains four original byte counters. The64 version additionally shifts/adds by32, so its low byte contains eight original counters.

More generally after stage k the low byte is the sum of the first2^k original byte counts. That sum is bounded by8*2^k. At the stages used here it never exceeds64, which is strictly below256. No carry can corrupt the low byte. Arithmetic wrap at the word's upper end is irrelevant to this low-byte identity.

The final0xff mask therefore yields P_16(x), P_32(x) or P_64(x), respectively. Their ranges are[0,16],[0,32],[0,64]. These ranges also establish that all result bits above the necessary count width are zero.

The HIA statement order is the complete no-fast-multiplier C order: pair subtraction, masked pair addition, nibble shift/add, byte mask, shift/add by8/16/32 where present, final byte mask. No multiplication was introduced into the HIA.

## 6. Fast-multiplier branches

For a word of m bytes, let B=sum_{j=0}^{m-1} c_j*256^j as above and let R=sum_{j=0}^{m-1}256^j, the0x0101... constant. The coefficient of256^k in B*R, before truncation, is the appropriate sum of c_j whose indices reach column k.

For every retained column the coefficient is at most sum_j c_j<=8m<=64<256. Thus there are no base256 carries between columns. The retained highest byte, column m-1, is exactly sum_j c_j. Unsigned multiplication truncates only columns m and above. Right shift by24 for32-bit or56 for64-bit selects the highest retained byte, giving P_32 or P_64.

This proves equality of both Linux CONFIG_ARCH_HAS_FAST_MULTIPLIER alternatives for every input, independently of a target processor's performance preference. It does not assert that this HIA uses a multiply instruction.

## 7. BITS_PER_LONG32 split branch

For any64-bit x, its high32 and low32 bits partition all64 bit positions. Therefore

P_64(x)=P_32(x>>32)+P_32(x mod2^32).

Each term is at most32, so the sum is at most64 and fits in unsigned32 without wrapping. Either fast or slow __sw_hweight32 implementation returns that term. Zero-extending the32-bit split-branch result equals the HIA unsigned64 result.

This is numerical equivalence. The implemented and planned native ABI is x86-64 LP64 unsigned long64. No native ILP32 calling convention is qualified by this proof.

## 8. ABI and metadata calculation

Each public function takes one scalar argument word and returns one scalar. Original type codes are u32=3 and u64=1. The borrowed-view contract field remains1 because the source profile is link-views; there are no borrowed arguments, so no alias/disjoint precondition is added.

The metadata header is four eight-byte words: HIALVW01 magic,version1,count4,record stride320. Each export record consists of five initial words, sixteen parameter-type slots,128 name bytes and three trailing words. Its size is40+128+128+24=320. Total bytes are32+4*320=1312.

Every record has kind2,arity1,effect8,calls0,contract1. Symbol indices are2,3,4,5 in the explicit export-list order8,16,32,64. Unused parameter slots and unused name bytes are zero. expected-metadata.hex contains the complete predicted bytes, clearly distinguished from a future actual compiler output.

There are no source imports or HIA calls and no external relocation records. The original view exporter still emits one internal call from each SysV wrapper to its HIA body, with original compiler fixups. Four internal wrapper calls are expected; a test requiring no CALL instruction anywhere would be incorrect.

## 9. Independent SMT queries and negative controls

The QF_BV reference is an unrolled sum of individually extracted input bits, not a copy of the SWAR grouping. Four population-count equivalences, four range checks, two full-u32 high-bit-independence checks, two fast-multiplier equivalences and two32-bit split equivalences produce14 counterexample queries, each expected UNSAT.

Four deliberate faults must instead produce SAT with fixed witnesses:

- At x=0x000000ff, replacing the8-result mask0xf by0x7 changes8 to0.
- At x=0x0000ffff, masking the16 count by0xf changes16 to0.
- At x=0x0000000100000000, counting only the low32 bits changes1 to0.
- At x=0x80000000, changing the32-bit repeated-one multiplier0x01010101 to0x01010100 changes1 to0.

These controls establish that the intended check distinguishes known wrong functions; no mutant changes the frozen HIA source or original compiler.

The expected18-result sequence is not an actual result. A future run must retain the complete solver input, version and binary identity, stdout/stderr, status and resource limits. unknown,timeout,error,missing output or nonzero exit must fail. Mathematical encoding, actual original compilation, complete object metadata and native C ABI validation are separate evidence layers.

## Remaining executable validation

The next compiler observer will use the unchanged43-file ordinary58c toolchain and two isolated exact-source invocations with the existing120-second/compiler bound. It will compare full stdout bytes and the complete original ELF, four symbols,1312 metadata, source types/effect8/contract1 and zero external relocations. It must not modify the existing graph's10/14/30 effect gate.

A separate reviewed native C ABI check may link the resulting object into an ordinary userspace harness after root authorizes its fixed source/tool identities. It should call the exact four C prototypes, compare to an independent bit-count loop, cover all low16 patterns with high-bit patterns, basis/complement/alternating/boundary64 values and deterministic broader inputs, and compare both original Linux arithmetic branches. Finite ABI checks are not an exhaustive replacement for the arithmetic proof. No guest, live kernel replacement or original native transaction harness is involved.
