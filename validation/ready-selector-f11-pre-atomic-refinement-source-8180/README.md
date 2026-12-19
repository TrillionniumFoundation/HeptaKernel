# f11 pre-atomic relation: source preparation

This packet freezes a new, uninvoked source/data checker and its whole-input observer. It does not contain an observed f11 machine-refinement result. The independent raw decoder previously completed once as terminal 2198e4; that original report supplies fixed instruction data, not value semantics.

## Fixed scope

The complete HIA source is d4de068775008199b30699cd89f756220d5b8f6a. The selected function is f11, source offset 22640, length 2657 bytes. Its machine interval in object ee8035b0ebab314f02a2bfa7f262f80721dd24bd is text [18083,20002): 334 instructions and 1919 bytes. The actual raw report is 8b58ec397e5e4be45fb1469dbef28a812cda8928.

The proposed relation parses all six HIA blocks and retains four blocks before the atomic operation or rejecting it: start, decode, compensate and invalid. The planned selected partition contains 307 encoded records /1773 bytes, including the untransferred LOCK CMPXCHG at 19811. The instruction-transfer partition contains 306 records /1768 bytes. The remaining 27 records /146 bytes are explicitly outside this theorem. These are fixed source and raw-data scope requirements; the new proof has not been observed.

f11 contains no HIA or machine CALL. The checker imports no helper theorem or callee summary. Its sole normal return within the selected scope is invalid's 65. Success 0, stale 66, atomic read/write behavior and MFENCE effects require a separate normal-event and tail composition.

## Source and machine obligations

The checker constructs source expressions independently of machine transfer, then compares every selected assignment, branch condition, parallel edge argument, rejection return and pre-atomic argument. It accounts for every selected byte and control edge, all consumed CF/ZF and all seven encoded UD2 sites. It retains source checked-shift trap paths; its one extra alignment rejection is excluded only after deriving the aligned-address predicate from the actual entry guard and typed phi substitution.

At the pre-LOCK cut the new report is designed to retain RDX=address, RAX=expected and RCX=desired together with the corresponding source cells at offsets -816, -1040 and -1056. RBP, RSP, saved output pointer (-8), saved BP (0) and incoming return address (8) must remain unchanged. The complete activation/control span is [-1712,16) relative to f11 RBP. All five phi scratch cells and all seventy source-value cells are pairwise disjoint qword cells.

The static model requires valid accessible argument, stack, code, control and output regions, physical isolation of distinct abstract regions, stable ownership, normal fetch/access/return, x86-64 mode and disabled CET shadow stack. Strong noninterference excludes concurrent mutation, interrupt/signal delivery and reentrancy in this relation. Numeric address tests prove no mapping, writable authority, physical isolation or SMP behavior.

## Provenance and complete inputs

The checker is a new source derivation from frozen f12 checker 96e5d49200d6e4ab34aa667693a0a68fcaa3c5e2. Forty-six complete top-level declaration spans /17341 bytes are unchanged; eighteen declarations are explicitly replaced and the helper-contract binder is removed. The complete forward/inverse text relationship is recorded in source-derivation.json. No prior proof, decoder or project module is imported or called.

The observer pins twelve complete inputs and rereads itself. Eleven inherited files are recoverable by exact member name from the existing original f11 decode archive. input-custody.json binds its manifest, whole gzip identity, five immutable base64 parts and all eleven member identities. The new checker and observer are complete standalone files in this packet, so all thirteen prepared files /2277877 bytes are recoverable without executing an old producer.

Fresh input preparation completed as 5b5c24, with full stdout and empty stderr retained. Every original and copied byte was reread; all destination files have mode0600. The only module checks so far were Node syntax-only invocations f9c720 and 58fef5, both exit0. Neither imported or called the new proof. preparation/originals.json preserves the exact original tool records.

## First-observation recipe

expected-recipe.json pins the two new sources, twelve fixed inputs, output directory and complete shell command. The prospective process has an empty inherited environment apart from fixed PATH and LC_ALL, a 384MiB Node old-space cap, an external 60-second TERM limit and a 5-second KILL grace. Output is fresh and exclusive. Full input postreads, result/failure, original initial/session/terminal and untruncated stdout/stderr are required. A result's status alone cannot authorize a success claim.

ROOT and an independent reviewer must finish the whole checker/observer review before the one new observation. An initial failure or unknown dispatch must be preserved and investigated; the recipe does not authorize replay. ROOT remains the only ref writer.

## Written source argument

source-shift-alignment-note.json separately proves the six HIA checked-shift count bounds and the full-width versus low-byte alignment identity. Its status is source-only. Connecting those algebraic facts to the exact machine guards still requires the pending new relation observation and any later saved-data join.

Compiler calls, target loading/execution, CPU emulation, old project methods, native units and guest runs are all zero in this packet. No whole-kernel or physical atomic/fence qualification is claimed.
