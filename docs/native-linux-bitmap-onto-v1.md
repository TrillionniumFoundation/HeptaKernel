# Linux bitmap_onto v1: isolated SOURCE correctness candidate

## State and configuration

This candidate has not run the project parser, component interpreter, HIA, compiler or native code. Its HIA is exactly `f3eddbc1e782c42f0f5b6c829c954507850d9ff7`, retained from the live-byte implementation. Pure JavaScript source inspection and independent finite mathematical comparisons are authoring evidence only.

| Configuration | Instruction fuel | Block fuel | State |
| --- | ---: | ---: | --- |
| `original-performance` | 65,536 | 8,192 | **BLOCKED** for the complete domain |
| `onto-source-correctness-v1` | 524,288 | 65,536 | Explicit, isolated SOURCE validation profile; unexecuted |

The new profile bounds interpreter verification work. It does not change the original performance target, any existing module default, or the HIA input domain. Calling this new VM without a profile still selects the original 65,536 / 8,192 limits. The controls explicitly choose the correctness profile for normal full-domain calls and separately require an original-profile full-domain call to exhaust fuel.

The same source has independently proven upper bounds of 385,103 instructions, 40,976 blocks, 12,287 byte loads and 8,192 byte stores. These are separately attaining metric bounds; their coordinates are not asserted to occur together. They fit the new correctness profile and exceed the original performance contract. The earlier direct bit baseline and its 894,183 / 131,678 bound remain preserved.

## Numeric contract

Two exports represent Linux unsigned-long profiles 32 and 64:

- `native_linux_bitmap_onto32_v1`
- `native_linux_bitmap_onto64_v1`

Both receive one exclusively borrowed mutable arena and four complete u64 words: destination byte offset, original byte offset, relative-map byte offset and raw bit count. Metadata parameters are `[7,1,1,1,1]`, effect mask 14, six physical words and output root 0. Only the count is normalized to its low 32 bits. The three offsets remain full-width u64 values.

The arena cap is 16,384 bytes. For positive nonalias calls, the bit domain is 1 through 32,768 and each independently checked padded prefix is at most 4,096 bytes. Every exact and partial overlap is admitted when its complete prefixes fit. This is a synchronous little-endian byte-access numeric extension, not a new claim about portable misaligned C pointers or concurrency.

Admission occurs in this order: arena cap; exact destination/original alias; low-32 zero count; positive count cap; complete destination prefix; complete original prefix; complete relative prefix. Full offsets are compared before subtraction. Exact destination/original alias and zero count make no memory access after the capture check. Every domain refusal preserves the complete root.

## Original Linux order and implementation

The lock records 39 complete files and 34 complete definitions at gregkh/linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. The original `bitmap_onto` body is in `lib/bitmap.c`, lines 683–709.

For a positive, nonalias call, Linux first clears the entire padded destination prefix. It then finds set positions in the current relative map in ascending order. For each visit, it tests the current original bit indexed by the visit ordinal, optionally sets the destination bit, and advances that ordinal. Earlier writes may change later reads. A snapshot of either full source and a rank recomputed from the live relative map are incorrect.

The HIA holds one current relative byte and reads only the original bytes actually consumed by that byte's set bits. It never prefetches an unconsumed next original byte. Its byte deposit is independently checked over all 65,536 mask/input pairs. The complete padded clear is one existing `buffer.fill_range` instruction; the component observer still records each physical byte store in order.

## Explicit component VM changes

The parent is the complete Fold component VM, retained under the fixtures path. Its source is unchanged. The new Onto file has a full three-span inverse for the header, parser and interpreter body; five generic helpers remain byte-identical.

The new VM supports the locked implementation of scalar `select`, byte `buffer.fill_range`, `bit.xor`, and the used narrow/usize operations. Wrapping arithmetic uses the declared width. Checked shifts reject counts outside 0–7 for u8 and 0–63 for u64/usize, then truncate left-shift results to that width. Fill validates the whole range before its first store, including zero-length ranges. It charges one HIA instruction and emits all ordered byte stores.

The parent leaf's 16 instructions per block and six private physical arguments were component-specific restrictions. This isolated parser uses at most 64 instructions per block and the existing compiler cap of 16 typed/physical parameters. Actual source maxima are 43 instructions per block, 11 typed parameters and 12 physical words. Public ABI remains six words. Source text stays bounded by 65,536 characters and 1,024 lines; all calls share four active frames and transitive fuel.

The fixed compiler's source implementation was inspected for select, fill and narrow shifts. The separately generated 71bb candidate body was not obtained; this source candidate does not claim new compiler or binary qualification.

## Four modules, twenty controls

The suite comprises the typed VM, independent live-word reference, deterministic cases and twenty test methods. The reference uses fresh little-endian Linux-word reads, ascending find-next behavior and whole-word read/modify/write. It does not use HIA byte-deposit arithmetic.

Planned six-list lengths are 3,984 corpus records, 1,024 golden records, 118 canonical properties, 60 mutated-source records, 33 parser refusals and 196 other controls. The 60 mutated-source records are explicitly partitioned into 32 semantic mutations that must return a different complete result and 28 primitive-conformance returns. Each returned record identifies its complete source variant and requested validation profile. The latter 28 are not presented as semantic failures of the canonical source.

The plan has 87 parses, 5,202 calls and 5,186 returns. The difference is 16 controlled nonreturns: two original-performance exhaustion cases, two exact instruction-boundary cases, two exact block-boundary cases, four checked-shift cases and six complete-fill-boundary cases. Their actual counter deltas must be captured and summed; no fixed instruction delta is substituted. A thrown run does not return an event trace, so failed controls preserve the actual arena and counters without inventing one.

Every successful record includes the entire variable-sized arena and both guards, all raw carrier words, actual block counts, load attribution and ordered memory events. Replaying the events must reconstruct the complete final arena and every load must observe preceding writes. Canonical records additionally require the independent full-root reference result and the padded clear before all live reads. All 128 profile-specific literals run at eight byte alignment offsets.

## Execution boundary

This is source-only validation material. No shared native runner, registry, main target, default runtime, allocator, privileged interface, guest operation or producer has been changed or started. The root agent must independently review the frozen tuple and separately authorize PREP and SOURCE execution. Native qualification and the original performance optimization remain separate pending work.
