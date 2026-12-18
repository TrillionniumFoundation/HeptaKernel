# Original18 preadv source lowering: equivalence and stack obligations

## Scope and fixed sources

This document concerns only the complete disjoint-profile adapter at `src/x86_vfs_preadv_syscalls_stack_lowered.hepta.in`, Git af4d0bcfb00a8f49cfe675e2dc4fe849d319a0de. Its baseline is `src/x86_vfs_preadv_syscalls.hepta`, Git db36d17239134ea3a1ea89e86824f0c0fd42b3c0. The reference catalog fixes the original profile lock, overlay, composition builder, strict builder and generator by complete byte identities.

The claim is conditional source-level functional equivalence for synchronous callers satisfying the original borrowed-view ABI, with the original buffer contents and the same provider responses. It preserves return values, memory accesses and writes, provider argument views, call ordering, and explicit loan termination. It is not a proof of the compiler, an observed machine-stack result, a new caller alias guarantee, or a claim that stack-exhaustion behavior is identical.

The candidate has not been parsed by the HIA compiler, compiled, linked, modeled, executed natively, or passed through the Analyzer. Every actual qualification is null. The failed original13 result and its original 65,536-byte policy remain unchanged.

## Complete source relation

The relation contains three unique, reversible complete source contexts:

1. Replace the complete public function with its phase-dispatch form and alpha-renamed inline of the complete old outer commit body.
2. Replace the complete adjacent `pvec_commit` plus `pvec_commit_exact` context with the unchanged complete `pvec_commit_exact`.
3. Append the three private phase helpers after the unchanged complete byte writer.

Applying those contexts forward gives every candidate byte; applying them in reverse order restores every baseline byte. Eleven other complete definitions are identical. The source header, public export and all four import declarations are identical. The six external CALL occurrences remain in the same source order: guard, owner preparation, iovec plan, positional RAM, iovec verification, owner commit.

The first physical block of every function is its declared entry, and the signature and entry parameter names/types match. Source checks account for 15 functions, 51 blocks, 410 distinct typed value declarations, 308 operation lines, 58 calls and 44 branch edges. All calls and edges refer to local typed values with exact arity/result types; no edge targets a function entry and no edge repeats a view argument. These textual checks do not substitute for the original compiler.

## Phase equivalence

### Exact admission, without speculative memory access

`pvec_parameters` begins with the original three length reads and comparisons: request 224, arena 33272 and state 9024. It does not read a request byte when shape admission fails. That failure returns the original internal-error word 4,294,967,291.

For an admitted shape, the original request-number byte reader runs once at offset 0. The original comparisons against 295 and 296 and the original wrapping subtraction remain. Recognized requests return private u64 values 0 or 1. Unrecognized requests return the original public word4,294,967,258. The root admits only private values below 2; all error words are larger, and casting them back to u32 is exact. No admitted operation can collide with an error.

After admission the original root `position` block is completely unchanged. It reads request offset 64 once and rejects values above 2^63−1 with the original word4,294,967,274 before the guard can mutate the arena. This source does not introduce a second position read.

### Guard and zero-count owner admission

The original `guard` and `admission` root blocks are byte-identical. The guard's byte reads, clearing of the saved request, call to `vfs_exec_io_syscalls`, and loan termination are unchanged.

The guard's FD read and the separate root-admission FD read are both retained. There is no claim that the original algorithm reads the FD only once overall. The admission still invokes `pvec_prepare` with count 0, the original operation, the observed FD, and the single saved position. Any nonzero admission status returns unchanged. All admission writes remain observable even if a later phase fails.

### Import phase and an injective continuation domain

The helper calls the complete unchanged `pvec_header` first and the complete unchanged `pvec_plan` second. The header result remains assigned and ignored, as in the baseline; a new success requirement is not invented.

Let u be the plan's u32 status and n the original u64 amount read at arena offset 12592. The helper returns:

- zero-extension of u when u is nonzero;
- zero for n=0;
- the original internal-error word when n>4096;
- 2^63 OR n when 1≤n≤4096.

Every terminal is in [0,2^32−1]. Every continuation is in [2^63+1,2^63+4096]. Therefore the two sets are disjoint on the full u64 domain admitted by these branches. The root's unsigned comparison against 2^63 recognizes exactly the continuation case; AND with 2^63−1 recovers n exactly. Zero-extension followed by wrapping u32 conversion recovers every terminal bit pattern.

These are pure integer operations with no shifts, memory writes or new checked-arithmetic trap. `bit.and` and `compare.ge` are existing operations in the original generator and profile family. Their first use in this adapter does not extend the compiler.

The importing helper no longer carries state, FD or operation through its local amount/size branch blocks. The suspended root already retains those exact SSA values. Resuming the original `preparing` block passes the original views, operation, FD, admitted amount and saved position. No buffer is reread to reconstruct them and no persistent scratch field is added.

### Preparation, RAM and verification

The root `preparing`, `ram` and `verify` blocks are completely unchanged. Their callees are complete unchanged definitions. Thus second owner preparation, positional RAM header writes, payload move, all borrower views, and verification staging occur in their original order.

A nonzero RAM provider status still maps to the original internal error, rather than being newly propagated. A nonzero verification status still returns exactly. Verification still copies the full user page into preview, stages the RAM reply, updates phase/position/epoch fields and calls the original iovec verifier with the original views. No failed phase is converted into success.

### Exact outer commit inline

The removed function `pvec_commit` was one straight-line block. Its complete instruction sequence is copied into the root commit block with a one-to-one identifier substitution. Arena/state/amount become ca/cs/cn; result becomes commit_rc; every other local gets a private commit_phase_ prefix. The source relation quotes the original and new bodies and the full mapping.

The sequence remains: write phase 2 at 4192; define the original literal ranges and amount cast; borrow the transaction, flat payload and canonical state; call the unchanged dynamic exact helper; end canonical, flat and transaction loans in that order. The old helper's final return is replaced by the already-existing caller continuation. The original comparison of commit_rc with the wrapped amount occurs only after every outer loan has ended.

The dynamic helper still borrows [0,amount) inside its flat argument, calls `open_owner`, ends that loan and returns the exact status. Its complete source is unchanged. No parameter-derived range is moved beside another live child of the common arena.

### Publication and all error exits

The new private publication helper contains the original publish, scatter_user and returned blocks. Operation 0 alone copies exactly 4096 bytes from preview 29176 back to user 0, then returns the original result. Operation 1 returns the result without that copy. The helper runs only after the original expected-amount comparison succeeds and after commit loans end.

The unchanged root returned/internal/negative blocks preserve those statuses. Private word_return only converts proved zero-extended original u32 terminal values back to u32. Empty import remains an early zero return; it cannot reach preparation, RAM, verification, commit or publication.

The transformation adds private calls and integer handoffs, but preserves all stateful phase order. Composition of the unchanged byte loops, unchanged provider calls and the phase arguments above proves the conditional source claim by following each original terminating branch. No new loop is introduced.

## Borrow and layout argument

The original caller must supply three correctly sized roots and obey the synchronous borrowed-view ABI: shared reads may alias, while every mutable argument must be disjoint from every other live argument. Neither this source nor its original public wrapper adds a runtime alias detector.

The unchanged relevant sibling intervals are:

| Phase | Arena children |
| --- | --- |
| Guard | user[0,4096), saved request[4192,4320) |
| Owner prepare | request[4192,4240), plan[4240,8456) |
| Iovec plan | user[0,4096), plan[12584,20840), header[20840,20920) |
| RAM | work[4336,8456), reply[8456,12584), request[25048,29176) |
| Verification | plan[12584,20840), request[20840,25048), preview[29176,33272) |
| Owner commit | transaction[4192,12584), flat[25080,29176) |

Each same-parent sibling offset and size is a literal usize constant in its original instruction sequence; touching endpoints are half-open and disjoint. Canonical state[0,8992) belongs to the separate state argument. All intervals fit the original root lengths.

The literal-only disjoint verifier does not prove scalar parameter bounds, casts or arithmetic as sibling disjointness. Consequently both complete dynamic exact helpers are retained as function boundaries. The new root never borrows [25080,25080+amount) directly beside the transaction. The exact RAM request slice also remains inside its original helper.

The newly outlined helpers create no derived loans. All original loan ends remain before function returns or branch handoffs. Publication does not access a parent while one of its commit children remains live.

## Compiler and stack obligations

The adapter stays in the original disjoint profile, compiler 853,923 bytes / SHA256 f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07. The preadv composition builder passes an explicit adapter_source directly to that compiler. The raw-v8 provider transformation is not applied to this already-disjoint source. Provider compiler identities remain their separate original identities.

The public signature remains three views/six register words. Private signatures reach six HIA values/eight expanded words, which use the existing private argument record and fit the original sixteen-value rule; the public six-word limit is not incorrectly applied to private functions. Declared entries `importing` and `publish` are physically first and match their signatures. No compiler capacity or instruction change is proposed.

Using the original frame formula as a conditional source estimate, root own debt changes from 2584 to 2120 bytes. The exact outer commit removal also removes its 856 own bytes and one 8-byte return address. Prefix totals and their scope are in the contract. The owner prepare prefix decreases 464; the owner commit prefix decreases 1328.

This is not a uniform decrease. The import helper adds 968 own bytes plus a return address while the root decreases 464, making header/iovec import routes 512 bytes larger. The standalone parameter-number route increases 592 and the final local publication phase increases 320. Those phases do not overlap the later provider calls, but their complete reachable paths must still be included by ROOT's whole-graph assessment.

Only future original-compiler objects, complete image/disassembly byte custody and unchanged original Analyzer evaluation can establish all 13 roots under 3 × incoming + 4096 ≤ 65536. The candidate does not raise that cap, drop roots, replace the Analyzer, or mark any actual stack result as passed.
