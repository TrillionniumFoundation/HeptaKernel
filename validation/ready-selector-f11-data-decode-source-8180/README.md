# Fixed complete f11 raw decoder: source-only handoff

This packet contains a new data-only decoder for the exact f11 range [18083,20002) in the fixed stack object ee8035b0. **The new decoder has not been invoked.** The complete 60,763-byte source is c7ef7a67c520923963621590a006937a3cc18cc8, SHA256 9dfcb1ba2da3b8aa769245b05dc61f8aadcd84f25077565c4fec213ac096933d.

A new source-only AST read completed as ff6d62, exit 0, without importing or executing the module. A separate saved-file inventory completed as 00fc4b, exit 0: the original listing's 334 rows cover 1,919 bytes and equal the current object in this interval. That inventory is not an invocation of the new raw decoder and supplies no source-to-machine semantic result.

## Fixed inputs and intended processing

The CLI requires five whole-file inputs: current object ee8035b0, current HIA source d4de0687, original complete listing 7ff647b8, saved three-operand stack/object relation c560f0bc, and complete baseline decoder source c2251593. Every file has an exact length, SHA256 and Git digest in input-contract.json and in the program.

The new program copies **24 complete definitions / 30,514 bytes** from c225 without modification, including the raw byte reader, REX/ModRM/SIB/immediate decoding, typed operand metadata, flags annotations, independent AT&T parser, fixed ELF framing and bounded file I/O. Common register/profile constants are also byte-identical. It adds no ISA family. A new own-source relation compares those complete source spans to the fixed baseline read as data before any decoding; the baseline module is never imported or called.

The raw decoder advances through every byte of the exact function before saved listing mnemonics or operands are parsed. Afterwards, each independently normalized listing operand must match the raw-derived projection. The complete old listing is also reconstructed, with the same three historical rel32 CALL operand changes outside f11, to match the current full text and inverse old object. That full-file data relation does not adopt the old stack/runtime conclusions.

The fixed HIA f11 body is 8bba145527f2972924150e4f396132d20e67c4b9, 2,657 bytes. Its six named blocks, five u64 arguments, u64 result, six checked shifts, one atomic operation and one fence are bound as source structure. The saved frame allocation is 1,712 bytes. Neither the source nor the selected machine range contains a CALL.

## New full-function checks

The prospective graph contains 334 raw records, 334 internal normal-control edges and ten architectural terminal edges, for 344 edges in total. These are acceptance requirements, not a claimed new observation. Every numeric target must be a decoded instruction start in the same full function. All records must be conservatively reachable when branch alternatives are retained; this does not imply every path is concretely reachable.

Six checked shifts retain their JB/UD2/shift triples. The alignment TEST DL,7 and short JE retain the seventh UD2. Three LEAVE/RET pairs remain explicit endpoints. LOCK CMPXCHG at 19811 and MFENCE at 19879 carry their exact access/flags annotations and conditional normal-continuation edges. The program does not infer actual alignment, memory validity, comparison outcomes, atomicity, ordering, feature support, return success or source semantics from these records.

Prospective finite controls consist of one final-byte truncation for each of the 334 records and 18 narrow encoding/listing/branch refusals. The interior-branch control uses START+2: START+1 is the valid MOV instruction boundary in this full-function range. No modified code is executed.

## Source difference and boundaries

source-derivation.json preserves two complete text replacements and demonstrates full forward and inverse equality from c225 to c7ef. The shared 24-definition core and common constants remain exact. The two changed regions are the fixed profile/input header and the full-function binding/graph/control/report tail.

The new result schema, if a later authorized observation succeeds, is heptakernel.ready-selector-f11-full-data-decode.v1. Outputs are fresh, exclusive mode-0600 data files. All five inputs and the method source are reread completely. A failure marker invalidates any partial success file, and the caller must also retain an original successful process terminal plus complete stdout and stderr.

expected-recipe.json is a prospective command and input map. It is not a workflow, an activation request or authorization to invoke the new decoder. ROOT and the independent peer must finish complete source review first; a future first observation must retain its actual terminal and all data without automatic retry.

No old project method, compiler, target object, native unit or guest has been invoked by this work. There is no new full f11 source/ABI/return refinement, no physical atomic/fence qualification and no general scheduler or whole-kernel claim in this source packet.
