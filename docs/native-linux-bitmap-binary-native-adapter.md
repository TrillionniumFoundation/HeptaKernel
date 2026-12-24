# Bounded bitmap binary ordinary adapter

This is a new, unexecuted data/ABI adapter candidate for the eight `linux_bitmap_binary_v1` exports. It does not add a component to the shared production runner. Its private runner fixture adds one component to the exact 27-component parent `435acc7f033cf04a27fc9eb84ff0b14dd9310d4c`; all 36 other top-level functions and the complete `GuardedRoot`, including the strict JSON observer, remain identical.

## Original source qualification

The complete original 40 source inputs are frozen at main `6ece551eb35a7dfefd1b795346b300ec89f27410`. The original SOURCE20 passed 20 controls with 40 unchanged inputs and five loaded modules. Its root review is `7a63fa4c925b427311435d852c9fe68399affdfa`; the collection packet is `136830b9188b3705f987c0291b497aca7c15d5ca`. Those original tests are source data for this adapter qualification and are not imported or rerun. The new adapter's SOURCE16 and BUILD/HOST/SAVED remain unexecuted.

The original core has eight functions, 120 blocks and 612 instructions. Its 65,536-instruction and 8,192-block interpreter budgets are unchanged. The 32/64 distinctions are unsigned-long value profiles; there is no claim that a 32-bit machine ABI has executed.

## Explicit captured-pair ABI

Each export takes `[readonly_pair, raw_nbits, raw_right_offset, mutable_destination]`, codes `[6,1,1,7]`, six register words, u64 result code 1 and effects 14. Eight flat records require 2,592 metadata bytes. The dynamic output argument is index 3; there is no fixed eight-byte output restriction.

The immutable pair can hold at most 8,192 bytes, representing two logical bitmaps of at most 4,096 bytes each. The destination can hold at most 4,096 bytes. The original unsigned-int count uses low32 in both profiles. Right offset retains its full raw u64 value. The pair's logical slices may overlap, while the destination is separately owned. Nonzero operations require the complete final 4- or 8-byte word and preserve the remaining destination suffix. Both captured caps are checked before normalized zero; zero then has no extent or right-offset requirement and does not write.

AND and ANDNOT mask their final partial word and return a strict integer Boolean 0 or 1. OR and XOR operate on the complete final word without that tail mask and return 0 for their original void-success convention. Refusal is the original u64 encoding of -22, with both complete roots unchanged.

## Full data preservation and proposed controls

All 4,640 original cases, labels, entry names, complete pair bytes, original destination bytes and both full raw carrier words are retained. The adapter maps label to id and creates independent mutable output copies. The only numerical oracle is the frozen original per-bit reference. All 29 author data pins are checked in full; 23 are exact Linux files. The other six preserve the profile, complete parent source bodies, literal fixture and complete VM inverse.

The planned 16 data controls cover the full 37,120-case synthetic matrix over offsets 0 through 7, all 192 original nine-field literals at eight offsets (1,536 golden observations), exact caps/zero/word extents, full-u64 right offsets, low32 count aliases, overlap of read-only slices, operation-specific tail behavior, complete refusal preservation and separate ownership. They include 70 synthetic-observer refusal records and 1,344 genuine JSON strict-type/structure refusal records using the pinned current observer's pure functions. These are planned counts, not execution results or machine calls.

The complete before and after allocation views include the original guard construction, pair and destination. Original bounds and invalid lengths remain corpus cases; cloning checks Python carrier types without prefiltering HIA admission. Invalid bool/float scalars, noncontiguous views, malformed oracle records and misleading equality aliases are rejected. The temporary pin fixtures use only the fresh directory supplied by a separately reviewed outer request.

## Scope and reproducibility

The bundle contains the original 40 inputs plus 11 new adapter, data-control, documentation and immutable fixture/proof paths. Full positional inverses reproduce the adapter's exact find-bit parent, the data controls' exact find-bit parent, and the private runner's exact shared parent. No compiler, loader, ctypes, machine runner or typed VM is imported by the data suite. Only six named pure native functions and two named static ABI functions are extracted from complete pinned fixture ASTs.

Future qualification must measure its own actual inputs, modules, reads, output counts and complete observations under a separately reviewed request. It cannot inherit source20 or find-bit adapter execution credit. The original six binary source streams remain subject to their own archival status; this candidate does not manufacture or replace raw source observations. No guest, kernel default runtime or whole bitmap subsystem completion is claimed.
