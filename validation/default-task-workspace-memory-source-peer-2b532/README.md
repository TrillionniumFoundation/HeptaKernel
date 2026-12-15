# Independent workspace-memory source peer

The complete HIA, ABI and document at **2b532ba6d93aa9177ff36d9ecf7fd89d3d0246e5** have been read and their full bytes, SHA-256 and Git blob identities verified. No unresolved source blocker was found after the fixed-sibling repair. This is source review, not compilation or behavior qualification.

## The actual source correction

The first candidate 267a07 used a computed request length next to two mutable siblings from the same record. The unchanged disjoint profile cannot prove that arrangement from nonliteral range operands. This was a source-contract finding, not an observed compiler failure.

The final version uses literal 3096/1072 request capacities and literal 16-byte reply/unused capacities in its two run helpers. Its new invoke helpers receive independent roots and create the exact dynamic request prefix there. The original providers still see 24+24*M and 32+16*(modules+1), never the outer capacities.

All 22 other complete functions and eight inherited helper bodies are byte-identical. Both complete provider adaptations reverse exactly to the fixed original sources. The entire old source reconstructs from the new text after restoring the two run bodies and removing the two invoke helpers. All call, effect, block-local operand and loan checks performed by the bounded independent text review pass; this does not replace the released compiler.

## Preserved semantics

Shapes and the complete old boot predicate precede every mutation. E820 remains first, and reservation staging occurs only on E820 success. The entire original u32 status is recorded and checked before either 16-byte reply. Complete 16384-byte snapshot freshness precedes all check-work writes, and successful revalidation compares every 24576 output byte. Late private writes are retained and do not grant physical authority.

The moved request-count reads occur after the corresponding attempt-field store. They read the same already-bounded packet count, at a disjoint location, under the original stable-input/exclusive-root contract. No branch, return classification, provider byte or parent write sequence changed.

## Evidence and limits

- report.json: complete review and explicit qualification limits.
- source-inventory.json: final three-file identities, exact dependencies, all 26 function hashes and eight helper derivations.
- borrow-fix.json: both old/new complete run functions, both new invoke helpers and reconstruction proof.
- lexical-inventory.json: complete source call graph, loan inventory and exact lexical constants.

The later document at a82e8fe44d6a319c9ee7e0b5842abfd137d13910 is separately byte-bound. Its only semantic-text change clarifies that the original providers' small statuses cannot provide actual high-bit return coverage. No provider substitution or code modification is allowed to manufacture such a result.

The intended 3-object/6-record/2-relocation/4-export composition and 2016 metadata bytes remain unmeasured. All four complete export stacks still require the original 65536-byte, factor-3, call-8, reserve-4096 gate. Mapping, lease/IF/current-task/both-CR3 authority and real allocate→zero→retain→publication remain open. No filesystem, Python, compiler, native, gate or guest ran in this review, and no ref moved.
