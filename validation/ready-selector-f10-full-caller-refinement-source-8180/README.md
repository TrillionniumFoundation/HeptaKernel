# Fixed f10 full caller refinement: source stage

Status: **SOURCE_ONLY_NOT_RUN**. The final checker is 37cd97823d1d4e97f0741ccd97cab296f1ccb781 and the whole-input observer is 0e1053963dc6b99549c735e322eee479c5d25c4f. Neither final program, nor either initial program, has been invoked as a proof or observer. The actual proof scene has not been prepared.

This package supplies a new conditional correspondence method for the complete f10 in the fixed stack-bounded-dispatch source and object. It preserves the original f10 raw decoder result, call-interface observation, and f38/f39 helper proof as immutable input data. It does not import or re-run their methods. ROOT alone owns repository ref updates and any later first-observation authorization.

## Fixed subject and intended result

The complete HIA input is d4de068775008199b30699cd89f756220d5b8f6a, 85,613 bytes. Its selected f10 body is the exact 2,168-byte slice starting at byte 30,968, with Git identity 387f0dac2588676c318e9761d266f2eb48bfa1ca. The fixed complete ET_REL object is ee8035b0ebab314f02a2bfa7f262f80721dd24bd, 73,120 bytes. The selected f10 machine interval is [25073,27612): 2,539 bytes and 400 independently saved raw instructions.

The previously observed raw report 9ae015fd96a3c5c2d32047afc89cd28135b1e7f1 supplies 409 complete CFG edges: 403 ordinary edges, three callee edges, and three returns. The new observer independently joins those saved records to the complete object bytes and reconstructs edges and predecessors before the new checker could be called. The new correspondence result itself remains unobserved.

The method keeps the nine HIA blocks, all 76 SSA cells, all assignments and phi values, three actual CALL sites, and all returns. The prospective constraints include 15 local source/machine path matches, 59 path-assignment comparisons and seven entry routes. The source-stage lexical calculation establishes the source counts; it does not establish those source/machine matches.

| CALL text offset | Callee entry | Argument recipe | Caller result slot |
| --- | --- | --- | --- |
| 27047 | f38 at 70373 | bits, count - 1, current | [-1296,-1288) |
| 27404 | f11 at 18083 | slot, before, count - 1, current, selected | [-1296,-1288) |
| 27530 | f12 at 22013 | slot, before, count, current, selected | [-1296,-1288) |

The argument vector uses 16-byte stride; each u64 payload is exactly eight bytes. Padding is not treated as a payload read. The actual full-qword return loads, rather than an assumed small return-code range, determine the subsequent state.

## Callee conditions are explicit

Every call result is a shared full-u64 witness for one paired source/machine invocation, site and event. The effectful f11/f12 calls are not modeled as deterministic pure functions of their arguments.

The f38 summary is connected to the previously observed complete helper relation 3936f807a7b4217057fb47cd8006eef3a29215f6, its original accepted ordinal 3 / terminal 16cc19, and its complete source, observer, output and raw-byte identities. All original helper premises remain necessary. Its result remains a full u64; this caller method does not silently narrow it to [0,65].

For f11 and f12, a matched normal completion is an explicit **unproved premise of this caller theorem**. It must return to the exact continuation, write the same complete u64 result to the designated result qword, restore the caller's RBP/RSP and preserve every other byte of the enclosing live activation. It must also preserve the enclosing f10 argument payloads, external output qword and immutable code. Allowed modifications are confined to its declared child activation, the designated parent result qword, and an independently paired shared-target event. Any such shared target must physically avoid the entire parent activation, the enclosing argument/output/code regions and the required private child regions.

That frame condition is separate from interval geometry. Disjoint numerical offsets alone do not prove that an opaque callee preserves an enclosing region.

After each normal-callee summary, the method forgets modeled volatile registers RAX/RCX/RDX/RDI/RSI and all six arithmetic flags. The later actual instructions must restore values that they use. It does not assume that flags or a previously held register value survive a callee. The f11/f12 normal-return premise supplies no proof of totality, absence of faults, physical atomicity, fence ordering or return codes 0/65/66.

The full parent activation is [-1808,16), including the saved output pointer, saved BP and incoming return address. Its sole permitted result exception is [-1296,-1288). Relative to the parent BP, the conservative complete child spans are:

| Callee | Complete child activation and control |
| --- | --- |
| f38 with nested f39 | [-4016,-1808) |
| f11 | [-3536,-1808) |
| f12 with its declared nested helper footprint | [-6256,-1808) |

The whole conservative enclosing activation is [-6256,16). This is a conditional memory-access and isolation contract, not an observed stack mapping or a global stack-authority certificate. Normal long-mode execution, mapped readable/writable stack and probe accesses, nonwrapping address translation, complete physical separation, immutable code, normal control return, CET shadow-stack exclusion and the declared noninterference conditions remain premises. The task makes no SMP, IRQ, CAS, guest or whole-kernel qualification.

## The seven source routes

Let A be the complete entry guard: 1 < count <= 32, current < count, selected < count and current != selected. Let idle mean current == count - 1. On the running reason-0 route, B = before & 0xffffffff and P is the full-u64 f38(B,count - 1,current) result. A contains no address, bitmap-cleanliness or generation guard.

| Source condition | Conditional normal result |
| --- | --- |
| not A | 65 |
| A and idle and reason != 2 | 65 |
| A and not idle and reason outside {0,1} | 65 |
| A and not idle and reason == 0, but not (P == selected and selected < count - 1) | 65 after the paired f38 completion |
| A and not idle and reason == 0, with P == selected and selected < count - 1 | full-u64 f11 result, following f38 |
| A and idle and reason == 2 | full-u64 f12 result |
| A and not idle and reason == 1 | full-u64 f12 result |

At most two direct calls occur on a source path and at most one is the atomic/read/write callee f11 or f12. No route is promoted from conditional normal completion to unconditional completion.

## Method and observer

The checker parses the entire fixed HIA text, uses exact BigInt u64 literals and independent symbolic expressions for HIA and normalized machine operations, and compares complete block paths, assignments, conditions, phi arguments, return values and call events. Entry substitution composes only the relations first checked locally. The instruction and CFG accounting covers the entire selected function.

The four planned normalized-metadata refusal controls target a changed comparison operand, a changed f11 departure argument, a truncated returned qword and a redirected f12 CALL. They are bounded future checks, not target executions and not currently observed passes.

The observer captures and hashes all input bytes before importing only the new captured checker through a data URL. The old decoder, proof and interface sources remain data. It binds:
- the original f10 decoder bf6ade terminal and complete stdout/empty stderr;
- the original helper 16cc19 terminal, exact accepted version and complete streams;
- the call-interface's original functions.exec V8 completion, without inventing an OS process terminal for it;
- the full 400 raw records, all 409 edges, all 51 saved interface-window records, the helper's complete 1,998-byte fragment, and the source bodies;
- the final result and all 21 complete input/postread identities.

The final recipe fixes 20 inputs totaling 3,464,255 bytes plus the 29,926-byte observer: 21 files and 3,494,181 bytes. It specifies fresh output and stdio paths, exclusive writes, input path/symlink and stable-file checks, mode-0600 data copies, a cleared environment, a 384 MiB Node heap limit, and an external 60-second TERM deadline with five-second KILL grace. Neither a missing failure marker nor a report status alone is sufficient: a successful original terminal, complete streams, whole postreads and the absence of any failure marker are all required.

## Preserved revisions and observed source checks

The initial checker 854d1d4c9127ee875c946f4bed55c47b1ecb4d7a and observer 14f2ee8ced1b91e96a8d6e2e2ce823ad57f50dc4 remain in initial-source/. Their original two syntax-only Node calls, c86f3e and 789509, both returned exit 0 with complete empty stdout/stderr. Neither call evaluated a module. The complete precheck, exact invocation texts, original tool terminal objects, stream contents and postreads are retained in original-source-stage-observations.json.

The final checker adds three contract/receipt text edits clarifying the enclosing frame condition. The final observer changes only the three checker identity literals. metadata/frame-condition-delta.json preserves the complete edits and exact whole-file forward and inverse equality. No transfer, comparison, substitution, path or control algorithm changed. The final revision has not been syntax-invoked; the earlier syntax receipts are not relabeled as observations of it.

metadata/complete-source-derivation.json records the initial derivation from the fixed inert f11 baseline sources. It contains all 57 checker and 29 observer line hunks with complete forward/inverse reconstruction; 29 checker definitions and seven observer definitions remain byte-identical. The definition selection is explicitly a lexical source relationship, not an AST or semantic proof.

metadata/saved-schema-check.json is a new bounded source/saved-data metadata observation over 19 complete ASCII text inputs totaling 3,390,311 bytes. Its 44 checks inspect the initial source, small offsets, row/edge/slot shapes and original receipt fields. It never evaluates a wide u64 numeric value through JS Number and it does not claim to read the current binary object. The complete methods and outputs are included. Their functions.exec data calculations are not described as OS process executions.

The final complete source and recipe blobs were separately read back byte-for-byte from Git. No actual proof output exists.

## Input custody and next boundary

input-custody.json gives exact complete blob identities and intended destination paths. The binary object has a complete retained custody route through the original 18-member f11 decoder archive: archive manifest c71df159aa1e5672c5f6bd7f7f1be0820fb2084a, member inputs/stack-object.data. All five Base64 part identities and the complete gzip identity are recorded. The previously observed cold restoration is a historical data receipt; its local path is a hint that must be checked again before a new copy.

The next authorized preparation must verify complete immutable inputs, create the new private scene, copy and read back every input and observer, and confirm that the output directory and both stream paths are absent. ROOT must then issue a separate gate for the exact first observation. This source-stage package neither invokes the proof nor supplies that gate.

All existing production source, tests, prior evidence and Git refs are unchanged by this package.
