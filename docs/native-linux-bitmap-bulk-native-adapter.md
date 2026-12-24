# Bitmap bulk ordinary native adapter: frozen source candidate

This is an unexecuted adapter and private runner candidate for the six bounded bitmap zero, fill and copy exports. The new 16 data controls and every new BUILD/HOST/SAVED phase remain unexecuted. No main branch or live shared runner was modified.

## Existing source qualification

The 39 original bitmap bulk source inputs remain byte-for-byte unchanged. Their original SOURCE20 passed and was published at commit a03e8985452f817d838140bf0c161ebb03fd3dfb, tree cd32b7148a3f04ef0a5e77fc436afcfd84b9eebe. The independent root actual review is aed3a500c35df27a073ea64c3c259a2a71c583dc; the complete source binding is 81c72d20849c9df99c3f2ba444b56f70a1280d9d. This qualification belongs to those source inputs. It does not establish execution of this adapter, its private runner, or native code.

The original ABI and source guide are retained exactly, including their candidate-time qualification wording. This new guide states the later source result separately. There are no same-value metadata aliases or rewritten source-suite outputs.

## Exact operation and carrier contract

Both numeric profiles normalize the full raw-u64 nbits argument to its low 32 bits, matching the pinned Linux unsigned-int count. Profile 32 or 64 selects the unsigned-long word extent; it does not claim an executed 32-bit process ABI.

Zero and fill accept one independently owned mutable destination and the complete raw count. Their parameter codes are [7, 1], three flattened register words, result code 1, and effect mask 12. Copy accepts the entire immutable captured source, a separate owned mutable destination, and the complete raw count. Its codes are [6, 7, 1], five flattened words, result code 1, and effect mask 14. The six records require 1,952 metadata bytes. All metadata contracts remain 1.

Every supplied view is checked against the 4,096-byte cap before the zero-count fast path. Zero normalized count succeeds without loading or storing payload bytes, including empty views. Otherwise count must be at most 32,768 and each required root must cover ceil(count / word_bits) complete words. These helpers change the complete word tail, including bits beyond nbits, and preserve every suffix byte outside that word extent. They do not perform a masked final-bit write.

Copy roots have separate ownership. The candidate does not model overlapping memcpy, concurrent mutation, device memory, faulting pointers, allocation, synchronization, or the full Linux bitmap subsystem. Linux functions return void; raw status 0 and unsigned encoding of -EINVAL are this bounded wrapper's explicit interface. Every failure preserves the complete destination, and copy always preserves the entire captured source.

The adapter accepts only exact int scalar carriers in the u64 range and exact bytes, bytearray, or one-dimensional contiguous format-B memoryview buffers. Bool, float, subclasses and malformed views are refused. No raw high bits, tail bytes, labels or duplicate values are dropped.

## Complete original case routing

All 3,006 original cases are retained in order. Zero and fill each have 480 cases per profile; copy has 543 per profile. The original labels, argument fields, raw count words, complete source and destination bytes, and duplicate argument values remain present. The adapter independently clones the owned destination.

The eight planned offsets are 0 through 7. The planned campaign contains 24,048 calls: 3,840 for each zero/fill entry and 4,344 for each copy entry. It contains 32,736 observed roots. With the unchanged 32-byte guards and alignment prefixes, one complete root state occupies 9,666,800 bytes; full before plus after payloads occupy 19,333,600 bytes. These are static length enumerations, not measured native results. The admitted/refused static split is 9,616 / 14,432 across those calls; the future data suite checks it against the actual original oracle outputs.

Every one of the 144 original eight-field literal facts is retained at all eight offsets, producing a planned 1,152 literal observations. Future pure-data outputs also retain 432 synthetic-record refusal witnesses and 976 genuine JSON-domain refusal witnesses. No stream is sampled or counted as machine execution.

## Exact ancestry and private runner

The adapter is an eight-region whole-file derivative of actual find-bit adapter 25c289a2e7af55ee2b9a8b0a1164d51937b6a181. Its checked-pin helper is unchanged. The controls derive from actual find-bit data controls 902ba6b7a3c13461bd558801c8e5b4c78c3e951a, whose SOURCE16 qualification was published at 5a9268d079ee425a1f16863feee6577c9154dbaa. Twelve complete utility helpers are retained. Whole-file forward and reverse proofs keep the complete parents.

The private proposal starts directly from frozen shared27 runner 435acc7f033cf04a27fc9eb84ff0b14dd9310d4c. Four explicit changes add only this component, its two data routes, its explicit source-data pin branch and the eight offsets. All 27 old registry entries remain identical. The other 36 complete functions, GuardedRoot, and the full strict observation validator are unchanged. Static helper 8ee2dcae191015a71a8301a4559e853da09a16a6 is unchanged. The private runner has 28 registry entries; this is not a shared28 publication.

There are 28 author data pins; 22 are complete pinned Linux files. The remaining six retain the profile and original lineage/literal data. The adapter checks every path, byte count, SHA256, Git blob identity and mode; the original author, source tests and typed VM remain data and are not imported.

## Candidate verification boundary

The planned snapshot contains 50 physical files: all 39 original source files and 11 new adapter, controls, guide and lineage fixtures. The 47 explicit FROZEN_INPUTS plus three self paths are fully declared. These are planned inputs; the later bounded PREP must measure the actual import and read closure.

The 16 new methods cover the six ABI records; all original cases and ownership; the complete eight-offset root matrix; all literal facts; low32 aliases in both profiles; cap-before-zero and complete-word extent admission; whole-word tail writes and unchanged suffixes; strict carriers and operation-specific arity; malformed oracle records; exact author literals and all pins; pin drift, mode and symlink refusal; complete private ancestry; exact JSON roots, indices, scalar types, guards, allocation ranges and copy-root non-overlap; and complete adapter/control parent restoration.

Only the adapter, original case generator and independent mathematical buffer oracle are imported. Six explicitly named pure validation/data functions are extracted from the frozen private runner, and two pure metadata functions from the static helper. No full machine runner module, compiler, decoder, loader, ctypes allocation, subject library, author main or typed VM is executed by these controls.

Four complete observation lists are retained without resetting or normalization: OBSERVATIONS, GOLDEN_OBSERVATIONS, REFUSAL_OBSERVATIONS and DOMAIN_OBSERVATIONS. Model calls and synthetic address tokens are labelled data-only. Original SOURCE20 counters and outputs are neither recomputed nor borrowed as native evidence.

A later exact PREP and source request must be reviewed independently before any execution. Ordinary BUILD/HOST/SAVED phases are separate conditional operations owned by the root. No guest, privileged, adoption, ownership, lease or default-runtime route is introduced.
