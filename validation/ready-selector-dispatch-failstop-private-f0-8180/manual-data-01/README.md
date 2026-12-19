# dispatch_failstop private f0: complete saved-byte manual relation

## Result and scope

The complete current 677-byte private f0 implements the three source blocks' local return-value filter, conditional on the separate normal-return and frame-preservation contract for its opaque f34 call. For an arbitrary 64-bit result q, it writes q to the outer result cell and returns normally exactly when q belongs to {0, 64, 65, 66, 69}. Otherwise it reaches UD2 without an outer result write. UD2 is an exception boundary; this record does not establish a physical stop, interrupt shutdown, or exception-handler behavior.

The evidence is a finite manual table of all 113 instructions, joined byte for byte to the current whole saved object. Four signed relative-control calculations and six immediately defined ZF uses are recorded. No decoder, symbolic interpreter, old checker, compiler, HIA program, object, loader, owner, device, or guest was invoked for this relation. The sole process observation is the bounded ordinary-data archive read described below.

## Complete current custody

The fixed source is src/x86_native_dispatch_failstop.hepta, Git ce006809b65d2b8f51b3abcfd1fb3cb95e7f38c6, 80,612 bytes. Its complete f0 text is included in manual-correspondence.json: 896 bytes, content Git 3a1da92832fa742fd8ae787b3a81515a5f3b17ea. The separately identified source f34 body is 932 bytes, content Git ede79d4afd9ce910bc49dda348c4fec1a4f7ffd3; identifying it does not establish its complete behavior.

The archive manifest is aea4dd7cd24c15e39ddf8b2427b55eecf372271e. Its original archive has 138 regular members, 11,948,578 original member bytes, and 16 fixed Base64 parts. The complete 2,981,615-byte gzip has SHA256 b9be1ed876652638cda4b1281c591dcb8e0e7ca46088bb00cccbdfb25dcd163c and content Git c3f6ba9b2843611e750da3eab4d579a3630dae30.

The unique new data read was original tool terminal 0b6873, exit 0, with no session or waits. It read and reread the manifest and 16 parts with whole identities and stable file metadata, verified the complete gzip, bounded decompression, checked the archive directory, and fully read the selected ordinary member pairs/dispatch_failstop/output-1. It did not execute or write an archive member as a program. Directory checks of all 138 members are distinguished from the complete individual payload hash of this selected object.

The selected whole object is 69,192 bytes, SHA256 954db350a8311ec76817345e75001649ba39be9c6b6ab7b8c4483c8982dbd1ff, content Git beeeb17d391aac24371acab15c516d00fd8d48aa. Its complete Base64 is preserved in whole-saved-object-data.json, Git 5274a1808982249570832da07c0548653d1cb454. The original inline data source, exact invocation, complete tool return and full output are preserved in original-data-read.json, Git 2e4baa0fb839baa855f6a3296441463836143919. Initial and terminal fields contain the same synchronous return; they do not represent two invocations.

The object's .text begins at file offset 64 and has 68,541 bytes. The reviewed half-open .text range is [65767, 66444), exactly 677 bytes, SHA256 9e2f88e8b2e8729c1ef910e4e5dd6df1de035eb3b1ce1633050f0a2622325a56, content Git 741f3c562db9dddc3d81763a7ce4bbd8a4255573. Object, section and slice content identities do not assert that bare binary Git blobs were created. The published JSON holds the complete object bytes and slice hex. No historical object's listing substitutes for these bytes.

## Local data and control correspondence

Let P be private RBP after the prologue, I the incoming RDI argument pointer, O the incoming RSI result pointer, and B a uniform code-load bias. The prologue allocates 960 bytes and reads a stack probe. Its complete own activation is [P-960, P+16), including saved BP at [P,P+8) and incoming return address at [P+8,P+16). O is saved at P-8.

Six full u64 inputs at I + 16*i are copied to local slots P-32-16*i and then to outgoing slots P-960+16*i. The CALL receives RDI=P-960 and RSI=P-448. Its return address is B+65976. After normal return, the result qword at P-448 is freshly reloaded into source result slot P-128; q retains its entire u64 domain.

| Instruction offset | Fixed calculation | Meaning |
| --- | --- | --- |
| 65971 | 65976 - 946 = 65030 | Opaque source f34 / native call cut |
| 66347 | 66353 + 33 = 66386 | JE to fatal-argument staging |
| 66381 | 66386 + 33 = 66419 | JMP to returned block |
| 66414 | 66419 + 23 = 66442 | JMP to UD2 |

The native target equation is exact. Source f34 and native target 65030 are paired explicitly at the opaque cut; this packet does not derive the callee's semantics or borrow it from another object.

Five 64-bit CMP instructions compare q with 0, 64, 65, 66 and 69. Each is immediately followed by SETE AL, then MOVZX EAX,AL. The EAX write clears the upper half of RAX, so every stored boolean qword is exactly 0 or 1. Four OR/AND-1 groups combine those five booleans. TEST at 66344 defines the ZF consumed by JE at 66347. The five CMP/SETE pairs and this TEST/JE are the only six consumed flag dependencies; opaque-call and OR/AND flags are not used.

Each branch transfers the full q through one scratch qword at P-960. Reusing outgoing argument slot zero happens only after the callee returns. The true branch assigns source rc at P-368 and writes q once through O at 66433, followed by LEAVE and RET. The false branch assigns source frc at P-384 and reaches UD2 at 66442 with no O write. The fixed static row lists contain 107 and 103 own rows respectively, counting CALL as one opaque cut; these are not observed execution counts.

The record enumerates all 23 source slots and all 33 syntactic ordinary stores across both branches. Every RBP-relative ordinary store lies inside [P-960,P); none writes saved BP or incoming RET. The explicit outer result store is separate. PUSH and CALL control writes are listed separately.

## Conditions retained

All eight premises are preserved verbatim in manual-correspondence.json. They require normal instruction fetch, the stack probe, qword accesses, allocation and control transfers; mapped normal-memory arguments/output; valid, physically separated complete activations and control cells; and absence of asynchronous or concurrent interference with protected state.

The opaque callee must return to 65976 with RBP=P, RSP=P-960 and arbitrary u64 q at [P-448,P-440). Its independent behavioral frame condition must preserve the complete caller activation [P-960,P+16) except that designated result qword. It must also preserve enclosing public-wrapper/ancestor frames, external argument payloads/output/code and required nonvolatile state. Its own private writes and separately permitted shared/device effects must not alias protected regions. Offset separation alone does not prove this behavior.

Normal CALL/RET and any relevant CET conditions remain assumptions. CET is not probed or simulated. The allocation of 960 bytes is not a transitive stack bound. The exceptional path makes no statement about delivery, handlers, hardware shutdown or subsequent state.

This packet does not establish full f34 semantics, an unconditional private f0 or public ABI, the other six pending private bodies, or kernel/SMP/IRQ/runtime qualification. It does not propagate the relation to source aliases in other objects. Git refs remain ROOT-owned.
