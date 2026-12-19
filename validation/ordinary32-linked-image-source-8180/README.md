# Static data checks for the linked ordinary32 image

The new `tools/check_ordinary32_linked_image.py` checks one complete linked image against all 32 exact input objects. It returns identities, mappings and export addresses for a future native transport to bind to memory. It opens no file, starts no process, imports no project module and loads no object. A returned `LINKED_IMAGE_DATA_PROFILE_PASS` establishes only the static data profile; the graph still says `PREPARED_NOT_ADMITTED`.

The source was prepared while the new candidate and ordinary provider recovery jobs had no admitted successful result. No successful object, shared image or original output was invented. Actual ELF compatibility remains **UNOBSERVED**.

## Inputs and provenance

Call `inspect_ordinary32_image(objects, linked_raw, *, candidate_identity)` with exactly 32 immutable whole-object byte strings in a tuple. Every object is limited to 1 MiB, the object total to 16 MiB and the shared image to 16 MiB. A future controller owns the CPU, memory, wall-clock and input-read boundaries.

The 31 original providers are fixed by whole size and SHA256 plus their original text SHA256 from dependency blob a3c4f05fcdc4cac1ad367c9bc3ff4d46e6188b09. Their total is 1,125,264 bytes. They occupy indices 0 through 25 and 27 through 31. Index 29 keeps the original 13,656-byte plan object and index 31 keeps the original 8,144-byte stack object. Later pages/init_stack variants do not enter this graph.

Index 26 is the new wait4 frame candidate. Its complete bytes must equal the required external identity triple. Its full 1,952-byte metadata must match the existing candidate expectation. The external identity is a required input because a generic syntactic or typed match cannot establish original CI provenance. The controller must bind it to complete original successful campaign/preparation evidence before using this checker.

The intended future linker command is the existing `ld -shared --no-undefined -Bsymbolic -z noexecstack` command, with one fresh output and the exact 32 ordered inputs. This function neither invokes nor attests that command. The GNU [linker options](https://sourceware.org/binutils/docs/ld/Options.html) describe symbolic local binding and undefined-symbol handling. The controller must separately record the actual host linker identity, argv, output, exit and ownership closure.

## Whole text and typed graph

Six whole functions are taken unchanged from frozen preparer 79534e50f993217433cdca75b7caad6ffbaebe85. They reconstruct the canonical eight-section objects, complete symbol/string tables and all typed records. The resulting graph has 68 records and 42 external calls: 62 records and 36 calls from the original providers, plus six records and six calls from the candidate. Every typed import has a unique provider with matching parameter/result/effect/contract fields.

The shared-image check uses every export anchor. Static and dynamic symbols must describe exactly the declared graph functions with their original sizes. All exports from one object must imply the same base. Objects must appear in their original order with only minimal 16-byte alignment.

For every object, the checker copies its entire original text, replaces only the declared four-byte operands, and compares the complete resulting span with the linked text. Each displacement is `S + A - P`, where `A = -4` and `P` is the operand address. The original instruction must be an E8 call with a zero operand, the signed displacement must fit in 32 bits, and the parser already requires disjoint complete call slots. Bytes between functions or outside exported spans are included in the whole-text comparison.

Only complete inert NOP sequences are accepted in alignment gaps of at most 15 bytes. The byte encodings follow GNU BFD's published [x86 code-fill work](https://sourceware.org/pipermail/binutils/2012-January/075403.html) and [long-NOP implementation discussion](https://ecos.sourceware.org/ml/binutils/2012-02/msg00076.html). The check recognizes bounded bytes; it does not call a disassembler. Its whitelist is deliberately narrow and may reject a different legitimate fill policy until the original complete result is inspected.

The whole nonallocated `.hia.abi` section must equal the exact concatenation of all 32 input metadata sections. It therefore contains 32 complete 32-byte headers and 68 complete 320-byte records, totaling 22,784 bytes. A summary count alone cannot pass this comparison.

## Shared-image load profile

Ten complete parsing, mapping, dynamic and hash functions are copied unchanged from gate inspector adb5038a528cba02d2a40e669b198abd69ac6269. The symbol-table function changes only by removing the gate-specific f0-at-zero assertion; the new outer checker replaces it with the exact complete ordinary32 export set and every original placement.

The shared image must have one RX mapping that exactly covers `.text`, an explicit nonexecutable stack, readable sorted LOADs and no ambiguous page permission or file mapping. Its virtual extent is capped at 32 MiB and begins at address zero. Every allocated nonempty section is bound to an exact complete file mapping. Additional code sections, writable executable pages and nonempty unbacked data are rejected.

The section, symbol and dynamic whitelists exclude undefined symbols, weak exports, TLS, IFUNC, libraries named by DT_NEEDED, constructors/finalizers, runtime relocations and text relocations. The checker reads the full dynamic array and requires every admitted semantic tag to be accounted for. Both supported hash formats bind their whole mapped section and verify all bucket/chain entries, complete export coverage and each actual name lookup.

This follows the relevant ELF [program-header](https://gabi.xinuos.com/elf/07-pheader.html) and [dynamic-linking](https://gabi.xinuos.com/elf/08-dynamic.html) structures, while accepting a much narrower profile. This is not a generic ELF loader certification. The current source includes no observation of an actual newly linked image.

## Transport handoff

The report includes the whole shared and text identities; the text file offset and virtual address; every export's name, size, text offset, linked virtual address and object index; and the unique `native_vfs_frame_bridge` entry. It also includes all 32 object identities in order, counts 32/68/42 with capacity 32, every relocation equation, each object's original/linked text identity, all metadata identities, and complete mapping/dynamic records.

The future transport must compare the ordered identities against the admitted preparation and gate input, load only the exact immutable checked image, and bind actual mapped file identity and permissions. Before and after native use it must compare the full loaded text and every export address. Persistent disjoint live root allocations, full 64-bit return values, full allocation/canary comparison, one-call ownership and first-failure preservation remain separate obligations. The expected after-state must not be passed to the native transport.

## Verification performed

The included JavaScript method completed 26 checks: complete copied-function relations, the sole symbol-parser deletion, all provider identity projections, old graph variant boundaries, complete decoded candidate metadata, the data-only import boundary, an independent bounded NOP grammar and signed rel32 arithmetic boundaries. The NOP model used 13 accepted and 10 rejected byte sequences; the arithmetic model used six scalar vectors. These controls executed in V8.

No Python syntax/import execution, actual ELF parsing, object payload recovery, linker command, DSO load, native call, full-root fixture, successful synthetic ELF or guest execution occurred. The source packet requires independent peer review before adoption. A source peer and a later data PASS do not close the real ordinary32 runtime or full Linux acceptance blockers.
