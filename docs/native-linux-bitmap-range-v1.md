# Bounded Linux bitmap interval set and clear

## Status and scope

This is an unexecuted source candidate at the pinned Linux baseline
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. It adds four independent,
call-free HIA leaves for bitmap interval mutation. It does not change the
existing internal single-bit allocator helper in `src/kernel.hepta`.

The candidate is intended to support later bitmap allocation and scheduler-mask
work. Those callers, synchronization, allocation policy and full kernel
integration remain separate tasks. Source controls and a typed interpreter are
provided; no source-suite, compiler, gate, decoder, library load, native call or
guest execution has been performed for this candidate.

## Numeric and memory contract

| Export | Linux unsigned long width | Operation |
| --- | ---: | --- |
| `native_linux_bitmap_set32_v1` | 32 | Set the admitted interval to one |
| `native_linux_bitmap_clear32_v1` | 32 | Clear the admitted interval to zero |
| `native_linux_bitmap_set64_v1` | 64 | Set the admitted interval to one |
| `native_linux_bitmap_clear64_v1` | 64 | Clear the admitted interval to zero |

Every export takes one `mutbuf` bitmap and two raw `u64` scalar carriers,
`raw_start` and `raw_count`. Both scalars normalize modulo 2^32 in **both**
word profiles: the selected Linux public functions declare both `start` and
`nbits` as `unsigned int`. A 64-bit word profile does not widen those
parameters. Full raw words remain in every corpus and observation record.

The word profile selects the captured Linux storage contract, with little-endian
bytes and least-significant-bit-first numbering. A future ordinary native
implementation still uses the existing ELF64 x86-64 borrowed-view ABI. This is
not a claim of a separate 32-bit host ABI.

Admission has a fixed order:

1. The supplied mutable view must contain at most 4,096 bytes. Oversized views
   return encoded EINVAL before any bitmap load or store, including for a zero
   count.
2. Normalize the two raw scalars to low 32 bits.
3. If the normalized count is zero, return success without any bitmap access.
   No nonempty interval, endpoint or word extent is required on this path.
4. Otherwise compute the mathematical sum `end = start + count` in u64 and
   require `end <= 32768`. The sum is at most 2^33-2 before this check, so it
   cannot wrap u64. A wrapped u32 endpoint is never admitted.
5. Before the first access, require
   `ceil(end / W) * (W / 8) <= captured_length`, where W is 32 or 64.
   Every intersected unsigned-long word must be captured in full. A trailing
   partial word is allowed only when the operation does not touch it.
6. Set or clear exactly the admitted half-open bit interval `[start,end)`,
   preserving every other bit, trailing byte and both allocation redzones.

For example, start `0xffffffff` and count one are rejected even though their
sum would become zero under u32 arithmetic. A one-bit operation at zero needs
four captured bytes in the 32-bit profile and eight in the 64-bit profile.
Empty views with a zero normalized count succeed, but an oversized view does
not. High raw bits in either scalar are preserved as evidence and ignored only
by the documented normalization.

The Linux functions return void. This wrapper returns zero for success and the
u64 encoding `18446744073709551594` for EINVAL. Every explicit invalid-input
return precedes all loads and stores, and therefore preserves the entire
mutable allocation. No atomicity, cancellation, hardware-fault recovery,
concurrent-writer, invalid-C-pointer or pointer-formation guarantee is claimed.
The view must be resident, stable and exclusively borrowed for the synchronous
call. The empty-input rule describes bounded value behavior, not otherwise
undefined C pointer arithmetic.

The admitted nonempty count is at most 32,768, so it is also within the positive
`int len` domain used by the selected `__bitmap_set` and
`__bitmap_clear` implementations.

## Optimized HIA and unchanged interpreter budgets

Each function has 11 blocks. The source contains four functions, 44 blocks and
298 instructions. The two set functions contain 73 static instructions each;
the two clear functions contain 76 each. All block parameters and instruction
results use unique names across their entire function.

A one-byte interval uses the intersection of its head and tail masks. A longer
interval performs masked read/modify/write only at its two endpoints. Every
complete middle byte is stored directly as 0xff or 0x00; the middle loop does
not load the bitmap or recalculate a mask.

The interpreter retains **65,536 instructions and 8,192 block entries** per
call, with one active frame and no HIA calls. If
`N = ceil(end/8) - floor(start/8)` is the number of touched bytes:

| Path | Set instructions | Clear instructions | Block entries | Loads | Stores |
| --- | ---: | ---: | ---: | ---: | ---: |
| One touched byte | 48 | 49 | 7 | 1 | 1 |
| N >= 2 | 48 + 5N | 50 + 5N | N + 6 | 2 | N |
| Empty normalized count | 12 | 12 | 3 | 0 | 0 |
| Capture-size refusal | 6 | 6 | 2 | 0 | 0 |
| Wide-endpoint refusal | 16 | 16 | 4 | 0 | 0 |
| Complete-word refusal | 25 | 25 | 5 | 0 | 0 |

N is at most 4,096. The exact static worst bound is therefore 20,528
instructions for set, 20,530 for clear, and 4,102 block entries. These are
source-derived bounds, not measurements from a run. The older every-byte mask
loop and its proposed enlarged budgets remain unexecuted development history;
they are not the candidate described here.

Optional block tracing records all scalar block parameters at entry. It is
enabled only for small dedicated trace cases. Ordinary corpus rows retain
complete loads, stores and block census without retaining every block state.

## Independent reference and meaningful source controls

The primary reference uses per-bit arithmetic and divmod. It neither parses HIA
nor reconstructs the HIA word or byte masks. A second test-only reference uses
independent full-word equations; the controls compare both models with actual
interpretation when a source campaign is later authorized.

The frozen corpus has a planned 16,300 rows, 4,075 per export. It includes all
256 first-byte patterns, word and byte boundaries, exact and deficient word
extents, zero-count/capture-order cases, raw high-bit aliases, endpoints across
2^32, fixed-seed cases and maximum captures. This finite set is not exhaustive
over all 4 KiB buffers or u64 input pairs.

There are 128 six-field literal GOLDENS, 32 per export, independently checked
by per-bit and whole-integer calculations during preparation. Source controls
will run each at eight allocation offsets. The source suite contains 20
methods covering:

- Full source and Linux pins, ABI metadata, function-wide SSA and whole parent
  reconstruction proofs.
- All corpus rows and literal vectors, full allocation redzones, first and last
  partial bytes/words, and zero-length admission ordering.
- High-bit aliases in both profiles, wide endpoint arithmetic and full-word
  extent refusal without partial mutation.
- Exact optimized instruction/block/load/store counts, including full 4 KiB
  mutations under the unchanged budgets.
- Independent word equations, idempotence, split-interval union, disjoint
  commutativity and set/clear complement relations.
- Sixty scoped HIA mutants: 56 wrong-result or wrong-admission mutations and
  four checked-shift exceptions, plus 40 strict parser refusals.
- Exact Python carriers and observation types, including bool/float aliases,
  malformed load/store/trace containers, canonical hex and complete-root
  mismatches. Four intentionally short-fuel cases fail before any access.

The intended successful campaign has 13,440 property rows, 1,024 literal
observations, 60 semantic-mutant rows, 40 parser-refusal rows and 288
Python/observer/pin-refusal rows, in addition to the corpus. The eight expected
admitted exceptions (four fuel and four checked shifts) leave calls minus
returns equal to eight. All of these are **planned** until a separately
authorized source run produces its original report and raw streams.

## Locked sources and ABI

The source lock preserves 26 complete Linux files and 13 complete selected
definitions, including both `__bitmap_*` functions, both public wrappers,
first/last word masks, bit addressing, the small constant predicate, generic
non-atomic bit operations and mask/type definitions. Both the top-level and
nested Linux commit fields identify the same commit. This is a declared
selected-source lock, not a complete Linux C compilation closure.

The author binds 32 immutable data inputs: those 26 Linux files, the original
Disjoint profile lock, three complete find-bit parent fixtures, the literal
table and the typed-interpreter inverse. Together with 11 component paths, the
planned physical source cohort contains 43 files. The exact AST/import closure
must still be measured by the later preparation stage.

Each export has parameter codes `[7,1,1]`, four flattened register words,
result code one, and effects read/write/trap (mask 14). Four records require
1,312 bytes of ABI metadata. There are no imports, allocator operations or
returned views. Full Linux acceptance and default-runtime integration remain
unqualified.
