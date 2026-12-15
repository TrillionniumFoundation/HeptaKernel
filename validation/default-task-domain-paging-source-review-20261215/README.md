# Initial domain paging: independent source review

The source, ABI and document at `a966205ba3851edc3ec65dcab94f0d9371334546` were read in full. No definite source-level blocker was found. This checkpoint records source analysis only; it does not execute the author, compiler, native provider or guest.

## Reused source and public boundary

Six complete helper bodies were independently reconstructed from the original `src/disk_init_user_paging.hepta`, Git blob `db550a7dc99d54b260ebb0a2ec1ed0500c80b4e2`. Their original and derived SHA256 values match the ABI with definition/call identifiers renamed only. The new caller also binds the complete unchanged domain-owner source and ABI. All three provider exports must remain in the eventual object graph.

Both public entries take config64, context65600 and image24704, use six machine argument words and return a complete u64. Shape checks precede payload access. The sole import receives readonly domain[40960,57344) and owner[4096,8736), then both loans end before the parent is read again. Its result is forwarded without truncation. The intended graph is two complete objects, six records and one external relocation under the original capacity24 gate; none of these graph counts is claimed measured here.

## Admission and initial phase

Admission checks all config values and four complete extents before calling the owner checker. The image extent is24704 bytes, including its final128-byte receipt; all six unordered resource pairs are checked. Context exclusion covers the complete122880-byte physical allocation even though only its65600-byte prefix is read.

After full owner admission, the selected slot must agree, generation must be1, all64 anonymous slots must be zero and all4096 current metadata bytes must equal the retained claimed metadata. This is intentionally limited to initial construction. It cannot overwrite a valid later owner while pretending to preserve live mappings.

Every init refusal precedes the first image write. The full output must initially be zero. Only bounded ordinary byte writes follow:3072 table words, receipt words1..15, and magic last. Input stability and legitimate allocated roots remain external premises. Magic-last is not concurrent atomic publication.

## Mapping and full byte coverage

The seventeen replacements were checked independently against their table indices, physical sources and permission constants. User code uses domain role0 and user stack role1; data uses2..5. Loader aliases use0,2,3,4,5 and deliberately skip stack. Two copy leaves, the explicit resident guard backing and three parent pointers use the correct config words and deltas.

The remaining table words come from the exact original baseline generator. All absent entries and guard gaps remain part of the comparison. Readonly check compares all16 receipt words and all3072 table words without an accessed/dirty mask. The receipt contains all64 config bytes, admitted slot and generation; its reserved word does not assert physical activation.

Independent text/type/control-flow analysis covers28 functions,115 blocks,560 instruction lines,66 call sites and101 branch/jump edges. All call/return/edge types and declared effects match, every block is reachable, there is no recursion, and both readonly loans have explicit ends. These are source-text checks, not execution of HIA.

## Remaining gates

The new caller and original owner must be independently double-compiled, admitted and bound as complete original objects. All five exports require actual combined-image stack measurements under the unchanged65536-byte,3×+4096 policy. A prior owner's standalone bound is not the combined bound.

Full admitted pair/boot identity, unique bootstrap ownership, actual root pointers and physical mappings, page-rounded backing reservation, cross-task/kernel/stack exclusion, privileged activation, loader-alias lifetime, current task/CR3/TSS/GS and live VM/usercopy integration remain separate obligations. Returned physical addresses are data and were not dereferenced. No physical page access, deliberate fault, protected memory, guest or ref update occurred.
