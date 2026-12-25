# Bounded Linux bitmap_cut source candidate

**State: UNEXECUTED.** This component contains two new HIA leaves, an independent integer reference, 4,544 deterministic raw-carrier cases, 128 literal facts, a typed source interpreter and 20 source controls. No source suite, HIA VM, compiler, native library, guest, shared runtime or privileged path has been executed for this candidate.

## Exact origin and absence check

The behavior source is Linux `lib/bitmap.c:bitmap_cut` at `gregkh/linux` commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. The complete pinned bitmap source is Git blob `ed685127a1073b175f8a15352b59749b790dd8d4`; generic `memmove` is retained from `lib/string.c` blob `a3778d5aab4afd2a1f1449ef8984ee6e33d8d56c`. The local flat source lock binds 23 complete files and 12 exact definition regions with their original line positions and whole identities.

The review base is main checkpoint 200, commit `d7bcc2d1ab97a8ee32de8f8559f0e5c589400293`, tree `a672c2e96f13fea99ff6b18b44de828f9271db03`. Its source tree `296c51f15b332bb240f55c41f38825cdff5e02aa` matches the preceding reviewed tree. All eight current bitmap HIA components were read in full: arr32, arr64, binary, bulk, complement, predicates, range and shift. Their 44 public exports contain no bitmap_cut leaf. Component filenames were also absent from the complete reviewed src/tests/tools/compatibility/docs inventories. Other agents confirmed that they had not staged bitmap_cut. This is a scoped repository inventory result, not a claim about unobserved branches.

## Public ABI and one captured allocation

| Property | Contract |
|---|---|
| Exports | `native_linux_bitmap_cut32_v1`, `native_linux_bitmap_cut64_v1` |
| Typed parameters | `arena:mutbuf, packed_offsets:u64, raw_first:u64, raw_cut:u64, raw_nbits:u64` |
| Metadata parameter codes | `[7, 1, 1, 1, 1]` |
| Physical argument words | 6: mutable-view address and length, then four scalar words |
| Result | u64 wrapper status: 0 or encoded EINVAL `18446744073709551594` |
| Effects | read, write, trap; mask 14 |
| Expected metadata | 2 exports; 672 bytes |
| Captured arena limit | 8,192 bytes |
| Logical bitmap limit | low32(nbits) <= 32,768 bits; rounded prefix <= 4,096 bytes |
| Byte order | Little-endian explicit unsigned-long numeric profiles |
| Allocation | One exclusively borrowed mutable allocation, preserved in full before and after |

The source byte offset is the low 32 bits of `packed_offsets`; the destination offset is its high 32 bits. Packing and unpacking are exact inverses on two unsigned 32-bit offsets. Each of the three remaining raw u64 words is retained unchanged in observations and independently normalized to its unsigned-int low 32 bits. The offsets are not additionally clamped or normalized after decoding.

A conventional separate readonly source view, mutable destination view and three scalar arguments would require seven physical words and would hide actual aliasing behind a disjoint-view contract. The single arena makes partial, complete and absent overlap explicit while keeping the existing six-word ABI. No compiler or borrow rule changes are required. Source bytes may change when they overlap destination writes; this is recorded as part of the whole mutable allocation.

The bytewise implementation supports unaligned offsets as a deliberate numeric-profile extension. It does not assert that every platform permits unaligned C unsigned-long pointers, that an ILP32 native ABI has run, or that arbitrary faulting Linux pointers are accepted.

## Linux operation order and unusual boundaries

Let W be 32 or 64, U=W/8, N=ceil(low32(nbits)/W)*U, F=floor(low32(first)/W)*U and r=low32(first)%W.

All access requirements are checked before the first load or store: arena cap; normalized nbits cap; source and destination offsets; complete source prefix N; complete destination prefix N; destination first-word extent F+U; and, only when r is nonzero, the source first-word extent F+U. A refusal leaves the entire arena unchanged and records no memory accesses.

For an admitted call:

1. If r is nonzero, load the original source first word and retain its low r bits as `keep`.
2. Perform overlap-safe memmove of all N bytes, including the entire padded last word.
3. Shift the destination suffix from F through N right by the normalized cut. This is the equivalent integer result of the original repeated one-bit word shifts. There is no logical-nbits tail mask.
4. Always read and merge the destination first word with `keep`, then write that complete word.

The implementation follows the original function body rather than substituting shift-helper boundaries. In particular:

- `nbits == 0` does not imply a no-access return. The conditional source keep and unconditional destination first-word access remain required.
- `cut == 0` still performs the memmove and final first-word merge.
- `first > nbits`, or a first word beyond the copied prefix, is accepted when its real extra word accesses fit. The final merge can change bytes outside the copied destination prefix.
- A source offset exactly one past the arena is accepted only when the source prefix is empty and r is zero.
- Very large cut values can produce an all-zero suffix in bounded time. The recorded cut remains the original raw word; no implicit clamp is exposed.
- For a 32-bit profile with a one-bit logical bitmap whose whole source word is all ones, cut=1 and first=0 produce the complete word `0x7fffffff`. Masking this result to the single logical bit would contradict the pinned body.

Every byte outside the union of the copied destination prefix and destination first word is unchanged. All external guard bytes are retained. These are byte-result semantics, not a promise to reproduce the original C loop's running time.

## Implementation and static resource proof

The HIA contains 2 functions, 74 blocks and 456 IR instructions. Each function has 37 blocks; the largest block has 15 instructions, 11 typed parameters and 12 physical parameter words. The isolated source parser admits at most 40 blocks per function. The compiler is unchanged, and its 16 typed/physical internal-parameter limit is enforced in both the author and interpreter grammar.

The source is 58,951 ASCII bytes and 536 lines. The existing 65,536-byte / 1,024-line admission, instruction fuel 65,536 and block fuel 8,192 remain unchanged.

Memmove uses forward or backward byte order according to the actual offsets, with three-byte groups and a zero-to-two-byte tail. The exact quotient `(N*2863311531)>>33` was independently checked against floor(N/3) for every integer N from 0 through 4,096. For a backward group ending at source offset zero, a terminal scalar stop may wrap to UINT64_MAX only after the final valid load. A zero tail then prevents any access through that value.

The suffix shift caches a byte before overwriting any overlapping destination byte. Word assembly uses checked shift counts 0..56, followed by a terminal unused increment; suffix byte shifts use counts 0..8.

The complete static path proof records a maximum of **64,503 instructions, 5,509 block visits, 8,208 loads and 8,200 stores**. A real overlapping witness is the 64-bit profile with arena length 4,097, source offset 0, destination offset 1, first=1, cut=1 and nbits=32,768. A disjoint 8,192-byte arena attains the same instruction bound. Extra first-word accesses outside the prefix and maximum normalized cut values do not introduce loops proportional to first or cut.

## Independent models and retained evidence plan

The reference snapshots the original source keep, copies a source slice, and applies one arbitrary-width integer shift to the full padded suffix. Source controls additionally compute every output bit directly from the initial source capture. The 128 literal whole-arena facts were frozen only after these two pure mathematical calculations agreed. They have not been used to claim a HIA execution.

The finite corpus retains all 4,544 generated entries, all four raw scalar words, whole arenas, labels and deliberate duplicates. It covers both overlap directions, exact aliasing, disjoint regions, byte/word/tail boundaries, all 256 dirty-byte patterns, maximum caps and cut values, high-u64 low32 aliases, all eight refusal priorities, one-past offsets, first beyond nbits, and zero nbits. Literal controls plan all eight allocation offsets, for 1,024 full-root observations.

The 20 methods also specify complete load/store order and value checks; exact path costs; a single-bit basis; 28 value/refusal mutations; 2 checked-shift mutations; 32 parser refusals; strict bool/float/container and full-root rejection; whole pinned-file and mode checks; and four admitted fuel exceptions. All six observation lists and VM counters are retained unchanged. If the suite is later run successfully, calls minus returns must equal six from the four fuel and two checked-shift exceptions; no counters are cleared to force that relation.

The controller writes original JSONL rows incrementally and measures their hashes in bounded chunks. Its raw lists remain intact. Full source snapshots include documentary fixtures; an external audit must separately identify actual functional reads.

## Complete lineage and qualification boundary

The new HIA is bound to a full-text shift donor inverse. The typed interpreter has seven explicit edits from the actual range interpreter; its execution engine after argument admission remains byte-for-byte identical. The author has four complete edits, preserving six original helpers. The controls have two complete source-region edits, preserving the four original identity/snapshot/mutation helpers. Every forward transformation and full reverse restoration is recorded. None imports the parent's execution qualification.

This candidate adds only isolated bitmap_cut files plus a reference to the existing immutable Disjoint toolchain lock. It changes no live shared runner, compiler, kernel default runtime, ownership/adoption gate, guest harness or main branch. SOURCE20, any adapter, ordinary native stages, full Linux acceptance and guest qualification remain pending.
