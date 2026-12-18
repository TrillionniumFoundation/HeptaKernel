# Linux bitmap weight: source proof and exact boundary

Status: SOURCE_ONLY. This is a mathematical source argument and a frozen finite fixture, not a compiler, typed-link, native, allocator or kernel PASS.

## Fixed original interface

The nine complete Linux files come from gregkh/linux commit7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. lib/bitmap.c defines __bitmap_weight(const unsigned long *bitmap, unsigned int bits), returning unsigned int through BITMAP_WEIGHT(bitmap[idx], bits). include/linux/bitmap.h defines bitmap_weight with the same unsigned-int length and result. Its small_const_nbits path is selected only when the compiler knows1<=nbits<=BITS_PER_LONG. Zero falls back to the generic implementation. The selected x86-64 LP64 model has64-bit unsigned long and32-bit unsigned int.

The HIA provider exports __bitmap_weight(readbuf,u32)->u32. The separate public object exports bitmap_weight(readbuf,u32)->u32 and imports the provider with identical type/effect/contract. Both public effects are read+trap (10), contract1. This pointer-plus-length borrowed ABI is not the original Linux pointer-only C ABI. No allocator, active kernel, COW or boot101 source changes.

## Complete unsigned domain and address bound

Let n be the u32 input, q=floor(n/64), r=n mod64. Then q<=67,108,863 and0<=r<=63. The source zero-extends n, obtains q by checked shift6 and r by AND63. Its full-word index starts0, advances1 only after an admitted full word, and stops exactly at q. There are q full visits and, only when r!=0, one tail visit at q.

Each visited k<=67,108,863, so k*8<=536,870,904. The original reader touches exactly offsets k*8 through k*8+7, never beyond536,870,911. Required byte extent is8*ceil(n/64)<=536,870,912. All multiplication, usize conversion and byte additions are exact on x86-64. The512MiB maximum is a proof case only; the finite experiment cannot allocate it beyond its retained128MiB budget.

The complete old linux_find_read_word body is retained, changing only its private declaration name to linux_bitmap_read_word. Eight checked byte loads are combined at shifts0,8,...,56. Unaligned borrowed bytes are supported on the stated little-endian model. A single atomic64-bit load is not promised.

## Word count and accumulation invariant

For nonzero64-bit w, w&(w-1) clears exactly its least significant set bit. linux_bitmap_word_weight starts count0, applies that operation only while w!=0, and increments a u32 counter. The number of set bits decreases by1, so termination takes at most64 iterations. Its guarded subtraction cannot underflow and its counter cannot overflow. This newly authored arithmetic computes the original hweight_long value; it is not a textual inverse of Linux's SWAR implementation.

At full-loop head index i, scan_weight is the exact count in positions[0,64*i), bounded by64*i. Each next full count is<=64. Thus all prefixes remain<=64*q<=n.

In a tail branch1<=r<=63. Checked1<<r followed by subtract1 creates the low-r mask. Linux ~0UL>>(-(nbits)&63) has shift64-r in this branch and creates exactly the same mask. Tail count<=r; final sum<=64*q+r=n<=UINT_MAX. Therefore every u32 accumulation is exact throughout the entire input domain, including n=4,294,967,295. Unused padding cannot affect the count.

For n=0, q=r=0. The source exits both tests without calling the byte reader or word counter; the public wrapper only delegates. NULL or PROT_NONE with a zero-length view is not dereferenced. Nonempty calls require a stable live word-padded readbuf with8*ceil(n/64) readable bytes. Reached invalid bytes keep the original HIA trap; no error sentinel conceals malformed memory. This is not the packed ceil(n/8) contract.

## Original C reference boundary

The selected reference header contains six exact complete fragments: BITMAP_LAST_WORD_MASK, small_const_nbits, hweight_long, BITMAP_WEIGHT, __bitmap_weight and bitmap_weight. The harness remaps the two C reference symbols with preprocessor names only. It compiles the complete original lib/hweight.c and original generic arch_hweight, const_hweight and hweight headers. Three compatibility headers supply types, declarations and empty userspace EXPORT_SYMBOL registration. No reference function behavior is replaced. With CONFIG_ARCH_HAS_FAST_MULTIPLIER absent, the original generic shift/add branch is selected.

For every fixed state, C reference routes are the generic function, public inline with volatile dynamic nbits, and a literal0..64 switch exercising the compile-time boundary. Larger sizes use the public dynamic fallback. HIA public always delegates, preserving the value without claiming a compile-time dispatch branch or atomic memory equivalence.

## Frozen finite data and planned calls

The202 lengths are every0..192 plus255,256,257,4095,4096,4097,65535,65536,65537. Each has seven patterns: zero, full, first, last, alternating bytes, sparse valid bits, padding-only. All tail widths1..63 therefore occur after0,1,2 complete words. There are1,414 complete records and227,768 fixed binary bytes.

The independent oracle verifies every payload bit against its recipe, then adds one bit at a time only below nbits. It uses no popcount builtin, no word-clearing loop and no candidate import. Four incorrect controls must differ: unmasked tail, omitted full prefix, ignored high half and u16-truncated counter.

Each fixed payload is placed at an aligned readable start, with its last required word against PROT_NONE, and at unaligned+1. The entire accessible region is set read-only before HIA calls and compared with its snapshot afterward. Both exports are called for every placement. NULL and PROT_NONE zero-size pointers add two calls per export. Planned top-level HIA entries are1,414*3*2+4=8,488. Each public call also reaches the provider internally; those are not extra top-level fixture entries.

Largest executed nbits65,537, extent8,200. The whole u32 domain is not enumerated. Complete expected stdout340,908 bytes fits the retained1MiB stream limit. All actual qualification stays null/false until complete original outputs are observed.

## Exact objects and retained limits

Provider metadata:1 export,352 bytes,no import/CALL relocation. Public metadata:1 export+1 import,672 bytes,one external CALL to __bitmap_weight. The original complete ELF/metadata/relocation readers must resolve exactly2 exports/1 import/1 CALL. The GNU link must preserve every original HIA text byte except the declared rel32 patch and concatenate all1,024 metadata bytes unchanged.

Each new source is compiled twice by the original810,457-byte58c compiler with whole-byte equality: four compiler calls. One GCC14 version query, one O2 build and one native run are planned. Compiler/GCC120s,native60s,coordinator600s,64MiB/file,2GiB address space and128MiB complete physical task/input/tool budget remain. No old PMM/find-bit/last-bit campaign, compiler bootstrap, kernel or guest execution is included.

## Discovered reader admission boundary

The original fdaff metadata reader allows parameter codes1,6,7 and would reject the correct u32 parameter code3. A separate frozen reader therefore replaces only its record type/effect predicate with the exact tuple parameters[6,3], result3, effects10, contract1. Every other metadata, symbol, padding, relocation and object-record predicate remains intact. This is an explicit new source specialization, not a claim that unchanged fdaff already accepts the interface. The original compiler and generated metadata are not changed.

## Fixture correction evidence

The original33-entry package contained195 incorrect padding-only payloads caused by a dangling else in the JavaScript generator. ROOT's two original pure-data failures and all old binary/plan/transcript bytes are preserved. Explicit branch braces fix only those195 payloads and their hashes; all input lengths, extents and expected counts remain unchanged. The unchanged Python per-bit oracle has now run once on all corrected1,414 records and four numerical controls with actual exit0; this is data-only evidence, not HIA or native qualification.
